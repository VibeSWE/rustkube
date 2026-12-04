//! Zero-dependency CEL lexer supporting full Kubernetes CEL literal and operator syntax.

use crate::error::{CelError, CelErrorKind, err_at, err_at1, err_cold};

/// Single lexical token emitted by [`tokenize`].
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum TokenKind {
    Ident(String),
    Int(i64),
    Uint(u64),
    Double(f64),
    String(String),
    Bytes(Vec<u8>),
    Bool(bool),
    Null,
    In,
    // Punctuation & delimiters
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Dot,
    DotQuestion,
    BracketQuestion,
    Comma,
    Colon,
    Question,
    // Operators
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Bang,
    Eof,
}

#[derive(Clone, Debug)]
pub(crate) struct Token {
    pub(crate) kind: TokenKind,
    pub(crate) offset: usize,
}

/// Tokenizes a CEL expression source string, enforcing `max_bytes`.
pub(crate) fn tokenize(src: &str, max_bytes: usize) -> Result<Vec<Token>, CelError> {
    if src.len() > max_bytes {
        return Err(err_cold(
            CelErrorKind::LengthLimitExceeded,
            "CEL expression exceeds maximum byte length",
        ));
    }
    let mut lex = Lexer {
        src,
        bytes: src.as_bytes(),
        pos: 0,
    };
    lex.lex_all()
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek2(&self) -> Option<u8> {
        self.bytes.get(self.pos + 1).copied()
    }

    fn peek3(&self) -> Option<u8> {
        self.bytes.get(self.pos + 2).copied()
    }

    fn lex_all(&mut self) -> Result<Vec<Token>, CelError> {
        let mut tokens = Vec::with_capacity(self.bytes.len() / 3 + 4);
        loop {
            self.skip_ws_and_comments();
            let start = self.pos;
            let Some(b) = self.peek() else {
                tokens.push(Token {
                    kind: TokenKind::Eof,
                    offset: start,
                });
                return Ok(tokens);
            };
            let kind = self.lex_one(start, b)?;
            tokens.push(Token {
                kind,
                offset: start,
            });
        }
    }

    fn skip_ws_and_comments(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                self.pos += 1;
            } else if b == b'/' && self.peek2() == Some(b'/') {
                self.pos += 2;
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn lex_one(&mut self, start: usize, b: u8) -> Result<TokenKind, CelError> {
        // Prefixed string/bytes literals: r"...", R'...', b"...", B'...', rb"...", br"..."
        if let Some(tok) = self.try_lex_prefixed_string(start)? {
            return Ok(tok);
        }
        match b {
            b'"' | b'\'' => self.lex_quoted(start, false, false),
            b'0'..=b'9' => self.lex_number(start),
            b'.' if self.peek2().is_some_and(|c| c.is_ascii_digit()) => self.lex_number(start),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => Ok(self.lex_ident(start)),
            _ => self.lex_punct(start, b),
        }
    }

    fn try_lex_prefixed_string(&mut self, start: usize) -> Result<Option<TokenKind>, CelError> {
        let b0 = self.peek();
        let b1 = self.peek2();
        let b2 = self.peek3();
        match (b0, b1, b2) {
            (Some(b'r' | b'R'), Some(b'"' | b'\''), _) => {
                self.pos += 1;
                self.lex_quoted(start, true, false).map(Some)
            }
            (Some(b'b' | b'B'), Some(b'"' | b'\''), _) => {
                self.pos += 1;
                self.lex_quoted(start, false, true).map(Some)
            }
            (Some(b'r' | b'R'), Some(b'b' | b'B'), Some(b'"' | b'\''))
            | (Some(b'b' | b'B'), Some(b'r' | b'R'), Some(b'"' | b'\'')) => {
                self.pos += 2;
                self.lex_quoted(start, true, true).map(Some)
            }
            _ => Ok(None),
        }
    }

    fn lex_punct(&mut self, start: usize, b: u8) -> Result<TokenKind, CelError> {
        let b2 = self.peek2();
        self.pos += 1;
        let kind = match (b, b2) {
            (b'|', Some(b'|')) => {
                self.pos += 1;
                TokenKind::Or
            }
            (b'&', Some(b'&')) => {
                self.pos += 1;
                TokenKind::And
            }
            (b'=', Some(b'=')) => {
                self.pos += 1;
                TokenKind::Eq
            }
            (b'!', Some(b'=')) => {
                self.pos += 1;
                TokenKind::Ne
            }
            (b'<', Some(b'=')) => {
                self.pos += 1;
                TokenKind::Le
            }
            (b'>', Some(b'=')) => {
                self.pos += 1;
                TokenKind::Ge
            }
            (b'.', Some(b'?')) => {
                self.pos += 1;
                TokenKind::DotQuestion
            }
            (b'[', Some(b'?')) => {
                self.pos += 1;
                TokenKind::BracketQuestion
            }
            (b'(', _) => TokenKind::LParen,
            (b')', _) => TokenKind::RParen,
            (b'[', _) => TokenKind::LBracket,
            (b']', _) => TokenKind::RBracket,
            (b'{', _) => TokenKind::LBrace,
            (b'}', _) => TokenKind::RBrace,
            (b'.', _) => TokenKind::Dot,
            (b',', _) => TokenKind::Comma,
            (b':', _) => TokenKind::Colon,
            (b'?', _) => TokenKind::Question,
            (b'<', _) => TokenKind::Lt,
            (b'>', _) => TokenKind::Gt,
            (b'+', _) => TokenKind::Plus,
            (b'-', _) => TokenKind::Minus,
            (b'*', _) => TokenKind::Star,
            (b'/', _) => TokenKind::Slash,
            (b'%', _) => TokenKind::Percent,
            (b'!', _) => TokenKind::Bang,
            _ => {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    start,
                    "unexpected character in CEL expression",
                ));
            }
        };
        Ok(kind)
    }

    fn lex_ident(&mut self, start: usize) -> TokenKind {
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || c == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = self.src.get(start..self.pos).unwrap_or("");
        match text {
            "true" => TokenKind::Bool(true),
            "false" => TokenKind::Bool(false),
            "null" => TokenKind::Null,
            "in" => TokenKind::In,
            _ => TokenKind::Ident(text.to_owned()),
        }
    }

    fn lex_number(&mut self, start: usize) -> Result<TokenKind, CelError> {
        // Hex integer literal: 0x... / 0X...
        if self.peek() == Some(b'0') && matches!(self.peek2(), Some(b'x' | b'X')) {
            self.pos += 2;
            let hex_start = self.pos;
            while self.peek().is_some_and(|c| c.is_ascii_hexdigit()) {
                self.pos += 1;
            }
            if self.pos == hex_start {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    start,
                    "expected hex digits after 0x",
                ));
            }
            let hex_str = self.src.get(hex_start..self.pos).unwrap_or("");
            return self.finish_int_literal(start, hex_str, 16);
        }

        let mut is_float = false;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') && self.peek2().is_some_and(|c| c.is_ascii_digit()) {
            is_float = true;
            self.pos += 1;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    start,
                    "expected exponent digits in float literal",
                ));
            }
        }

        let num_str = self.src.get(start..self.pos).unwrap_or("");
        if is_float {
            let val: f64 = num_str.parse().map_err(|_err| {
                err_at1(
                    CelErrorKind::SyntaxError,
                    start,
                    "invalid float literal",
                    num_str,
                )
            })?;
            if !val.is_finite() {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    start,
                    "non-finite float literal",
                ));
            }
            Ok(TokenKind::Double(val))
        } else {
            self.finish_int_literal(start, num_str, 10)
        }
    }

    fn finish_int_literal(
        &mut self,
        start: usize,
        digits: &str,
        radix: u32,
    ) -> Result<TokenKind, CelError> {
        let is_uint = matches!(self.peek(), Some(b'u' | b'U'));
        if is_uint {
            self.pos += 1;
            let val = u64::from_str_radix(digits, radix).map_err(|_err| {
                err_at1(
                    CelErrorKind::SyntaxError,
                    start,
                    "invalid uint literal",
                    digits,
                )
            })?;
            Ok(TokenKind::Uint(val))
        } else {
            // Note: unary `-` is parsed separately, so `9223372036854775808` is handled
            // in the parser when preceded by unary `-` if parsed as u64; for literals
            // directly, parse as i64 (or keep special case via u64 check in parser).
            if let Ok(v) = i64::from_str_radix(digits, radix) {
                Ok(TokenKind::Int(v))
            } else if u64::from_str_radix(digits, radix).ok() == Some(i64::MIN.unsigned_abs()) {
                // Allow `i64::MIN` magnitude; parser verifies unary `-` precedes it.
                Ok(TokenKind::Int(i64::MIN))
            } else {
                Err(err_at1(
                    CelErrorKind::SyntaxError,
                    start,
                    "integer literal out of 64-bit signed range",
                    digits,
                ))
            }
        }
    }

    fn lex_quoted(
        &mut self,
        start: usize,
        raw: bool,
        is_bytes: bool,
    ) -> Result<TokenKind, CelError> {
        let Some(quote) = self.peek() else {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                start,
                "expected quote delimiter",
            ));
        };
        let triple = self.peek2() == Some(quote) && self.peek3() == Some(quote);
        self.pos += if triple { 3 } else { 1 };

        if is_bytes {
            let mut out = Vec::new();
            self.scan_quoted_bytes(start, quote, triple, raw, &mut out)?;
            Ok(TokenKind::Bytes(out))
        } else {
            let mut out = String::new();
            self.scan_quoted_string(start, quote, triple, raw, &mut out)?;
            Ok(TokenKind::String(out))
        }
    }

    fn peek_char(&self) -> Option<char> {
        self.src.get(self.pos..)?.chars().next()
    }

    fn scan_quoted_string(
        &mut self,
        start: usize,
        quote: u8,
        triple: bool,
        raw: bool,
        out: &mut String,
    ) -> Result<(), CelError> {
        while let Some(b) = self.peek() {
            if b == quote {
                if triple {
                    if self.peek2() == Some(quote) && self.peek3() == Some(quote) {
                        self.pos += 3;
                        return Ok(());
                    }
                    self.pos += 1;
                    out.push(char::from(quote));
                    continue;
                }
                self.pos += 1;
                return Ok(());
            }
            if !triple && (b == b'\n' || b == b'\r') {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    self.pos,
                    "unescaped newline in string literal",
                ));
            }
            if b == b'\\' && !raw {
                self.pos += 1;
                self.read_string_escape(out)?;
            } else {
                let Some(ch) = self.peek_char() else {
                    break;
                };
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(err_at(
            CelErrorKind::SyntaxError,
            start,
            "unterminated string literal",
        ))
    }

    fn scan_quoted_bytes(
        &mut self,
        start: usize,
        quote: u8,
        triple: bool,
        raw: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), CelError> {
        while self.pos < self.bytes.len() {
            let Some(b) = self.peek() else { break };
            if b == quote {
                if triple {
                    if self.peek2() == Some(quote) && self.peek3() == Some(quote) {
                        self.pos += 3;
                        return Ok(());
                    }
                    self.pos += 1;
                    out.push(quote);
                    continue;
                }
                self.pos += 1;
                return Ok(());
            }
            if !triple && (b == b'\n' || b == b'\r') {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    self.pos,
                    "unescaped newline in bytes literal",
                ));
            }
            if b == b'\\' && !raw {
                self.pos += 1;
                self.read_bytes_escape(out)?;
            } else {
                out.push(b);
                self.pos += 1;
            }
        }
        Err(err_at(
            CelErrorKind::SyntaxError,
            start,
            "unterminated bytes literal",
        ))
    }

    fn read_string_escape(&mut self, out: &mut String) -> Result<(), CelError> {
        let esc_pos = self.pos;
        let Some(c) = self.peek() else {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                esc_pos,
                "unterminated escape sequence",
            ));
        };
        self.pos += 1;
        match c {
            b'a' => out.push('\x07'),
            b'b' => out.push('\x08'),
            b'f' => out.push('\x0C'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'v' => out.push('\x0B'),
            b'\\' => out.push('\\'),
            b'"' => out.push('"'),
            b'\'' => out.push('\''),
            b'`' => out.push('`'),
            b'?' => out.push('?'),
            b'x' | b'X' => {
                let v = self.read_hex_digits(2, esc_pos)?;
                let ch = char::from_u32(v).ok_or_else(|| {
                    err_at(CelErrorKind::SyntaxError, esc_pos, "invalid \\x escape")
                })?;
                out.push(ch);
            }
            b'u' => {
                let v = self.read_hex_digits(4, esc_pos)?;
                let ch = char::from_u32(v).ok_or_else(|| {
                    err_at(CelErrorKind::SyntaxError, esc_pos, "invalid \\u escape")
                })?;
                out.push(ch);
            }
            b'U' => {
                let v = self.read_hex_digits(8, esc_pos)?;
                let ch = char::from_u32(v).ok_or_else(|| {
                    err_at(CelErrorKind::SyntaxError, esc_pos, "invalid \\U escape")
                })?;
                out.push(ch);
            }
            b'0'..=b'3' => {
                let v = self.read_octal(c, esc_pos)?;
                out.push(char::from(v));
            }
            _ => {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    esc_pos,
                    "unknown escape sequence in string literal",
                ));
            }
        }
        Ok(())
    }

    fn read_bytes_escape(&mut self, out: &mut Vec<u8>) -> Result<(), CelError> {
        let esc_pos = self.pos;
        let Some(c) = self.peek() else {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                esc_pos,
                "unterminated escape sequence in bytes literal",
            ));
        };
        self.pos += 1;
        match c {
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0C),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'v' => out.push(0x0B),
            b'\\' => out.push(b'\\'),
            b'"' => out.push(b'"'),
            b'\'' => out.push(b'\''),
            b'`' => out.push(b'`'),
            b'?' => out.push(b'?'),
            b'x' | b'X' => {
                let v = self.read_hex_digits(2, esc_pos)?;
                out.push(u8::try_from(v).unwrap_or(0));
            }
            b'0'..=b'3' => {
                let v = self.read_octal(c, esc_pos)?;
                out.push(v);
            }
            _ => {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    esc_pos,
                    "invalid escape sequence in bytes literal",
                ));
            }
        }
        Ok(())
    }

    fn read_hex_digits(&mut self, count: usize, err_pos: usize) -> Result<u32, CelError> {
        let mut v = 0u32;
        for _ in 0..count {
            let Some(b) = self.peek() else {
                return Err(err_at(
                    CelErrorKind::SyntaxError,
                    err_pos,
                    "truncated hex escape sequence",
                ));
            };
            let digit = match b {
                b'0'..=b'9' => u32::from(b - b'0'),
                b'a'..=b'f' => u32::from(b - b'a') + 10,
                b'A'..=b'F' => u32::from(b - b'A') + 10,
                _ => {
                    return Err(err_at(
                        CelErrorKind::SyntaxError,
                        err_pos,
                        "invalid hex digit in escape sequence",
                    ));
                }
            };
            v = (v << 4) | digit;
            self.pos += 1;
        }
        Ok(v)
    }

    fn read_octal(&mut self, first: u8, err_pos: usize) -> Result<u8, CelError> {
        let d0 = u32::from(first - b'0');
        let Some(b1) = self.peek() else {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                err_pos,
                "truncated octal escape",
            ));
        };
        let Some(b2) = self.peek2() else {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                err_pos,
                "truncated octal escape",
            ));
        };
        if !(b'0'..=b'7').contains(&b1) || !(b'0'..=b'7').contains(&b2) {
            return Err(err_at(
                CelErrorKind::SyntaxError,
                err_pos,
                "invalid octal digit in escape sequence",
            ));
        }
        self.pos += 2;
        let val = (d0 << 6) | (u32::from(b1 - b'0') << 3) | u32::from(b2 - b'0');
        u8::try_from(val)
            .map_err(|_err| err_at(CelErrorKind::SyntaxError, err_pos, "octal escape > 255"))
    }
}
