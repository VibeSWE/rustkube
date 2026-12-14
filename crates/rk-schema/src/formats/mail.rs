//! The `email` format: strfmt `IsEmail` (`default.go:89-92`) =
//! Go 1.26 `net/mail.ParseAddress(s)` succeeds with a non-empty address.
//!
//! A port of `net/mail/message.go:237-987` that keeps only success or
//! failure. It accepts what Go accepts, including a display name
//! (`Name <a@b>`), a trailing `(comment)`, a quoted local part, an IP
//! domain literal and a group holding exactly one address (`g: a@b;`). An
//! RFC 2047 encoded word in a display name fails only when it is well formed
//! and names a charset other than UTF-8, ISO-8859-1 or US-ASCII, as Go's
//! default decoder has no other charsets.

use super::net::std_parse_ip;

type Res<T = ()> = Result<T, ()>;

/// Go `utf8.DecodeRune` over the parser's remaining bytes.
enum Rune {
    End,
    Invalid,
    Char(char, usize),
}

fn decode(s: &[u8]) -> Rune {
    let Some(&b0) = s.first() else {
        return Rune::End;
    };
    let len = match b0 {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        _ => return Rune::Invalid,
    };
    s.get(..len)
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|t| t.chars().next())
        .map_or(Rune::Invalid, |c| Rune::Char(c, len))
}

fn is_vchar(r: char) -> bool {
    ('!'..='~').contains(&r) || !r.is_ascii()
}

fn is_atext(r: char, dot: bool) -> bool {
    match r {
        '.' => dot,
        '(' | ')' | '<' | '>' | '[' | ']' | ':' | ';' | '@' | '\\' | ',' | '"' => false,
        _ => is_vchar(r),
    }
}

fn is_qtext(r: char) -> bool {
    r != '\\' && r != '"' && is_vchar(r)
}

fn is_wsp(r: char) -> bool {
    r == ' ' || r == '\t'
}

fn is_dtext(r: char) -> bool {
    r != '[' && r != ']' && r != '\\' && is_vchar(r)
}

/// Go `mail.ParseAddress(s)` succeeds (the address it returns is never
/// empty).
pub(crate) fn is_email(s: &str) -> bool {
    P { s: s.as_bytes() }.parse_single_address().is_ok()
}

struct P<'a> {
    s: &'a [u8],
}

impl<'a> P<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.first().copied()
    }

    fn consume(&mut self, c: u8) -> bool {
        match self.s.split_first() {
            Some((&f, rest)) if f == c => {
                self.s = rest;
                true
            }
            _ => false,
        }
    }

    fn skip_space(&mut self) {
        while let Some((b' ' | b'\t', rest)) = self.s.split_first() {
            self.s = rest;
        }
    }

    fn advance(&mut self, n: usize) {
        self.s = self.s.get(n..).unwrap_or_default();
    }

    fn skip_cfws(&mut self) -> bool {
        self.skip_space();
        while self.consume(b'(') {
            if self.consume_comment().is_none() {
                return false;
            }
            self.skip_space();
        }
        true
    }

    /// Bytes of a comment whose `(` is consumed, `None` when unclosed.
    fn consume_comment(&mut self) -> Option<Vec<u8>> {
        let mut depth = 1u32;
        let mut out = Vec::new();
        while let Some(c) = self.peek() {
            if depth == 0 {
                break;
            }
            if c == b'\\' && self.s.len() > 1 {
                self.advance(1);
            } else if c == b'(' {
                depth += 1;
            } else if c == b')' {
                depth -= 1;
            }
            if depth > 0 {
                out.extend(self.peek());
            }
            self.advance(1);
        }
        (depth == 0).then_some(out)
    }

    fn parse_single_address(&mut self) -> Res {
        let n = self.parse_address(true)?;
        if !self.skip_cfws() || !self.s.is_empty() || n != 1 {
            return Err(());
        }
        Ok(())
    }

    /// Returns how many addresses were parsed (a group can hold several).
    fn parse_address(&mut self, handle_group: bool) -> Res<usize> {
        self.skip_space();
        if self.s.is_empty() {
            return Err(());
        }
        if self.consume_addr_spec().is_ok() {
            self.skip_space();
            if self.peek() == Some(b'(') {
                self.consume_display_name_comment()?;
            }
            return Ok(1);
        }
        if self.peek() != Some(b'<') {
            self.consume_phrase()?;
        }
        self.skip_space();
        if handle_group && self.consume(b':') {
            return self.consume_group_list();
        }
        if !self.consume(b'<') {
            return Err(());
        }
        self.consume_addr_spec()?;
        if !self.consume(b'>') {
            return Err(());
        }
        Ok(1)
    }

    fn consume_group_list(&mut self) -> Res<usize> {
        self.skip_space();
        if self.consume(b';') {
            return if self.skip_cfws() { Ok(0) } else { Err(()) };
        }
        let mut n = 0;
        loop {
            self.skip_space();
            n += self.parse_address(false)?;
            if !self.skip_cfws() {
                return Err(());
            }
            if self.consume(b';') {
                return if self.skip_cfws() { Ok(n) } else { Err(()) };
            }
            if !self.consume(b',') {
                return Err(());
            }
        }
    }

    /// `consumeAddrSpec`: restores the input on failure.
    fn consume_addr_spec(&mut self) -> Res {
        let orig = self.s;
        let r = self.addr_spec_inner();
        if r.is_err() {
            self.s = orig;
        }
        r
    }

    fn addr_spec_inner(&mut self) -> Res {
        self.skip_space();
        match self.peek() {
            None => return Err(()),
            Some(b'"') => {
                if !self.consume_quoted_string()? {
                    return Err(());
                }
            }
            Some(_) => {
                self.consume_atom(true, false)?;
            }
        }
        if !self.consume(b'@') {
            return Err(());
        }
        self.skip_space();
        match self.peek() {
            None => Err(()),
            Some(b'[') => self.consume_domain_literal(),
            Some(_) => self.consume_atom(true, false).map(drop),
        }
    }

    /// `consumePhrase`: fails only when no word was read before an error.
    fn consume_phrase(&mut self) -> Res {
        let mut words = 0usize;
        let mut encoded_pending = false;
        let mut failed = false;
        loop {
            if words > 0 && !self.skip_cfws() {
                return Err(());
            }
            self.skip_space();
            if self.s.is_empty() {
                break;
            }
            let mut is_encoded = false;
            let mut encoded_nonempty = false;
            if self.peek() == Some(b'"') {
                if self.consume_quoted_string().is_err() {
                    failed = true;
                    break;
                }
            } else {
                let Ok(atom) = self.consume_atom(true, true) else {
                    failed = true;
                    break;
                };
                match rfc2047(atom) {
                    Rfc2047::CharsetError => {
                        failed = true;
                        break;
                    }
                    Rfc2047::Encoded { nonempty } => {
                        is_encoded = true;
                        encoded_nonempty = nonempty;
                    }
                    Rfc2047::Plain => {}
                }
            }
            if is_encoded {
                encoded_pending |= encoded_nonempty;
            } else if encoded_pending {
                words += 2;
                encoded_pending = false;
            } else {
                words += 1;
            }
        }
        if encoded_pending {
            words += 1;
        }
        if failed && words == 0 {
            return Err(());
        }
        Ok(())
    }

    /// `consumeQuotedString` (the opening `"` is at the front); returns
    /// whether the quoted text is non-empty.
    fn consume_quoted_string(&mut self) -> Res<bool> {
        let mut i = 1;
        let mut escaped = false;
        let mut nonempty = false;
        loop {
            let Rune::Char(r, size) = decode(self.s.get(i..).unwrap_or_default()) else {
                return Err(());
            };
            if escaped {
                if !is_vchar(r) && !is_wsp(r) {
                    return Err(());
                }
                nonempty = true;
                escaped = false;
            } else if is_qtext(r) || is_wsp(r) {
                nonempty = true;
            } else if r == '"' {
                break;
            } else if r == '\\' {
                escaped = true;
            } else {
                return Err(());
            }
            i += size;
        }
        self.advance(i + 1);
        Ok(nonempty)
    }

    /// `consumeAtom`: the input advances even when a strict (non-permissive)
    /// dot rule then fails, as in Go.
    fn consume_atom(&mut self, dot: bool, permissive: bool) -> Res<&'a [u8]> {
        let mut i = 0;
        loop {
            match decode(self.s.get(i..).unwrap_or_default()) {
                Rune::Invalid => return Err(()),
                Rune::End => break,
                Rune::Char(r, size) => {
                    if !is_atext(r, dot) {
                        break;
                    }
                    i += size;
                }
            }
        }
        if i == 0 {
            return Err(());
        }
        let (atom, rest) = self.s.split_at(i);
        self.s = rest;
        if !permissive
            && (atom.starts_with(b".")
                || atom.ends_with(b".")
                || atom.windows(2).any(|w| w == b".."))
        {
            return Err(());
        }
        Ok(atom)
    }

    /// `consumeDomainLiteral`: `[dtext]` holding an address `net.ParseIP`
    /// accepts.
    fn consume_domain_literal(&mut self) -> Res {
        if !self.consume(b'[') {
            return Err(());
        }
        let start = self.s;
        let mut len = 0;
        loop {
            match self.peek() {
                None => return Err(()),
                Some(b']') => break,
                Some(_) => {}
            }
            let Rune::Char(r, size) = decode(self.s) else {
                return Err(());
            };
            if !is_dtext(r) {
                return Err(());
            }
            len += size;
            self.advance(size);
        }
        let dtext = start.get(..len).unwrap_or_default();
        if !self.consume(b']') || !std_parse_ip(dtext) {
            return Err(());
        }
        Ok(())
    }

    /// `consumeDisplayNameComment`: every space/tab-separated word must
    /// decode (a well-formed word in an unknown charset fails).
    fn consume_display_name_comment(&mut self) -> Res {
        if !self.consume(b'(') {
            return Err(());
        }
        let comment = self.consume_comment().ok_or(())?;
        let charset_error = comment
            .split(|&c| c == b' ' || c == b'\t')
            .filter(|w| !w.is_empty())
            .any(|w| matches!(rfc2047(w), Rfc2047::CharsetError));
        if charset_error { Err(()) } else { Ok(()) }
    }
}

/// Outcome of `addrParser.decodeRFC2047Word` (`message.go:868-905`) with the
/// default decoder.
enum Rfc2047 {
    /// Not an encoded word, or one whose text does not decode: kept as is.
    Plain,
    /// Decoded; `nonempty` when the decoded text has any bytes.
    Encoded { nonempty: bool },
    /// Well formed and decodable, but in a charset Go cannot convert.
    CharsetError,
}

/// `mime.WordDecoder.Decode` (`mime/encodedword.go:198-226`).
fn rfc2047(word: &[u8]) -> Rfc2047 {
    if word.len() < 8
        || !word.starts_with(b"=?")
        || !word.ends_with(b"?=")
        || word.iter().filter(|&&c| c == b'?').count() != 4
    {
        return Rfc2047::Plain;
    }
    let inner = word.get(2..word.len() - 2).unwrap_or_default();
    let mut parts = inner.splitn(3, |&c| c == b'?');
    let (Some(charset), Some(encoding), text) = (parts.next(), parts.next(), parts.next()) else {
        return Rfc2047::Plain;
    };
    let text = text.unwrap_or_default();
    if charset.is_empty() {
        return Rfc2047::Plain;
    }
    let decodes = match encoding {
        [b'B' | b'b'] => base64_std_ok(text),
        [b'Q' | b'q'] => q_ok(text),
        _ => false,
    };
    if !decodes {
        return Rfc2047::Plain;
    }
    let known = ["utf-8", "iso-8859-1", "us-ascii"]
        .iter()
        .any(|k| go_equal_fold(charset, k));
    if known {
        Rfc2047::Encoded {
            nonempty: !text.is_empty(),
        }
    } else {
        Rfc2047::CharsetError
    }
}

/// Go `strings.EqualFold(target, charset)` for the lowercase ASCII targets
/// above: ASCII letters fold by case, and `ſ` (U+017F) folds to `s`, `K`
/// (U+212A) to `k`.
fn go_equal_fold(charset: &[u8], target: &str) -> bool {
    let Ok(cs) = std::str::from_utf8(charset) else {
        return false;
    };
    let mut a = cs.chars();
    let mut b = target.chars();
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                let x = match x {
                    '\u{017F}' => 's',
                    '\u{212A}' => 'k',
                    _ => x.to_ascii_lowercase(),
                };
                if x != y {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// `qDecode`: `_`, `=XX` hex escapes, printable ASCII and `\t\n\r`.
fn q_ok(s: &[u8]) -> bool {
    let mut i = 0;
    while let Some(&c) = s.get(i) {
        match c {
            b'=' => {
                let (Some(h), Some(l)) = (s.get(i + 1), s.get(i + 2)) else {
                    return false;
                };
                if !h.is_ascii_hexdigit() || !l.is_ascii_hexdigit() {
                    return false;
                }
                i += 3;
            }
            b'_' | b' '..=b'~' | b'\n' | b'\r' | b'\t' => i += 1,
            _ => return false,
        }
    }
    true
}

/// Go `base64.StdEncoding.DecodeString` succeeds: padded quanta, `\r`/`\n`
/// skipped anywhere, nothing but newlines after the padding.
fn base64_std_ok(s: &[u8]) -> bool {
    let is_b64 = |c: u8| c.is_ascii_alphanumeric() || c == b'+' || c == b'/';
    let is_nl = |c: u8| c == b'\n' || c == b'\r';
    let mut it = s.iter().copied().peekable();
    loop {
        let mut j = 0;
        while j < 4 {
            let Some(c) = it.next() else {
                return j == 0;
            };
            if is_b64(c) {
                j += 1;
                continue;
            }
            if is_nl(c) {
                continue;
            }
            if c != b'=' || j < 2 {
                return false;
            }
            if j == 2 {
                while it.next_if(|&c| is_nl(c)).is_some() {}
                if it.next() != Some(b'=') {
                    return false;
                }
            }
            return it.all(is_nl);
        }
    }
}
