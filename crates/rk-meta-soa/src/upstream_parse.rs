//! Byte-exact port of upstream `labels.Parse` *error reporting*
//! (`staging/src/k8s.io/apimachinery/pkg/labels/selector.go:480-930` at
//! v1.37.3: `Lexer`, `Parser`, `NewRequirement`, `validateLabelKey`,
//! `validateLabelValue`), so API servers can return exactly the message
//! `kube-apiserver` puts in its `400 BadRequest` for a bad `labelSelector`
//! (e.g. `unable to parse requirement: found 'prod' expected: '('`).
//!
//! [`label_parse_error`] only decides acceptance and wording; matching stays
//! with [`crate::LabelSelector`]. Request-path only (one call per LIST /
//! WATCH), never per row.

/// `labels.Token` (`selector.go:452-478`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tok {
    Error,
    EndOfString,
    ClosedPar,
    Comma,
    DoesNotExist,
    DoubleEquals,
    Equals,
    GreaterThan,
    Identifier,
    In,
    LessThan,
    NotEquals,
    NotIn,
    OpenPar,
}

/// `string2token` (`selector.go:482-495`).
fn string2token(s: &[u8]) -> Option<Tok> {
    Some(match s {
        b")" => Tok::ClosedPar,
        b"," => Tok::Comma,
        b"!" => Tok::DoesNotExist,
        b"==" => Tok::DoubleEquals,
        b"=" => Tok::Equals,
        b">" => Tok::GreaterThan,
        b"in" => Tok::In,
        b"<" => Tok::LessThan,
        b"!=" => Tok::NotEquals,
        b"notin" => Tok::NotIn,
        b"(" => Tok::OpenPar,
        _ => return None,
    })
}

/// `isWhitespace` (`selector.go:504`).
fn is_whitespace(ch: u8) -> bool {
    matches!(ch, b' ' | b'\t' | b'\r' | b'\n')
}

/// `isSpecialSymbol` (`selector.go:509`).
fn is_special_symbol(ch: u8) -> bool {
    matches!(ch, b'=' | b'!' | b'(' | b')' | b',' | b'>' | b'<')
}

/// `labels.Lexer`: byte-oriented like Go, `0` doubles as end of input.
struct Lexer<'a> {
    s: &'a [u8],
    pos: usize,
}

impl Lexer<'_> {
    fn read(&mut self) -> u8 {
        match self.s.get(self.pos) {
            Some(&b) => {
                self.pos += 1;
                b
            }
            None => 0,
        }
    }

    fn unread(&mut self) {
        self.pos = self.pos.saturating_sub(1);
    }

    fn scan_id_or_keyword(&mut self) -> (Tok, String) {
        let start = self.pos;
        let mut end = start;
        loop {
            let ch = self.read();
            if ch == 0 {
                break;
            }
            if is_special_symbol(ch) || is_whitespace(ch) {
                self.unread();
                break;
            }
            end = self.pos;
        }
        let buf = self.s.get(start..end).unwrap_or_default();
        let lit = String::from_utf8_lossy(buf).into_owned();
        (string2token(buf).unwrap_or(Tok::Identifier), lit)
    }

    fn scan_special_symbol(&mut self) -> (Tok, String) {
        let mut buf: Vec<u8> = Vec::with_capacity(2);
        let mut last: Option<(Tok, usize)> = None;
        loop {
            let ch = self.read();
            if ch == 0 {
                break;
            }
            if !is_special_symbol(ch) {
                self.unread();
                break;
            }
            buf.push(ch);
            if let Some(t) = string2token(&buf) {
                last = Some((t, buf.len()));
            } else if last.is_some() {
                self.unread();
                break;
            }
        }
        match last {
            Some((t, n)) => (
                t,
                String::from_utf8_lossy(buf.get(..n).unwrap_or_default()).into_owned(),
            ),
            None => (
                Tok::Error,
                format!(
                    "error expected: keyword found '{}'",
                    String::from_utf8_lossy(&buf)
                ),
            ),
        }
    }

    fn lex(&mut self) -> (Tok, String) {
        let mut ch = self.read();
        while is_whitespace(ch) {
            ch = self.read();
        }
        if ch == 0 {
            return (Tok::EndOfString, String::new());
        }
        self.unread();
        if is_special_symbol(ch) {
            self.scan_special_symbol()
        } else {
            self.scan_id_or_keyword()
        }
    }
}

/// `ParserContext`: `in` / `notin` are identifiers in the `Values` context.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ctx {
    KeyAndOperator,
    Values,
}

/// `selection.Operator` subset the parser produces.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SelOp {
    None,
    Exists,
    DoesNotExist,
    In,
    NotIn,
    Equals,
    DoubleEquals,
    NotEquals,
    GreaterThan,
    LessThan,
}

struct Parser {
    items: Vec<(Tok, String)>,
    position: usize,
}

const EOS: (Tok, &str) = (Tok::EndOfString, "");

impl Parser {
    fn adjust(tok: Tok, ctx: Ctx) -> Tok {
        if ctx == Ctx::Values && matches!(tok, Tok::In | Tok::NotIn) {
            Tok::Identifier
        } else {
            tok
        }
    }

    fn lookahead(&self, ctx: Ctx) -> (Tok, &str) {
        let (t, l) = self
            .items
            .get(self.position)
            .map_or(EOS, |(t, l)| (*t, l.as_str()));
        (Self::adjust(t, ctx), l)
    }

    fn consume(&mut self, ctx: Ctx) -> (Tok, String) {
        let (t, l) = self
            .items
            .get(self.position)
            .map_or((Tok::EndOfString, String::new()), |(t, l)| (*t, l.clone()));
        self.position += 1;
        (Self::adjust(t, ctx), l)
    }

    /// `Parser.parse` (`selector.go:692-722`): `Some(message)` on error.
    fn parse(&mut self) -> Option<String> {
        loop {
            let (tok, lit) = self.lookahead(Ctx::Values);
            match tok {
                Tok::Identifier | Tok::DoesNotExist => {
                    if let Err(e) = self.parse_requirement() {
                        return Some(err_join("unable to parse requirement: ", &e));
                    }
                    let (t, l) = self.consume(Ctx::Values);
                    match t {
                        Tok::EndOfString => return None,
                        Tok::Comma => {
                            let (t2, l2) = self.lookahead(Ctx::Values);
                            if t2 != Tok::Identifier && t2 != Tok::DoesNotExist {
                                return Some(err_found(l2, ", expected: identifier after ','"));
                            }
                        }
                        _ => {
                            return Some(err_found(&l, ", expected: ',' or 'end of string'"));
                        }
                    }
                }
                Tok::EndOfString => return None,
                _ => {
                    return Some(err_found(
                        lit,
                        ", expected: !, identifier, or 'end of string'",
                    ));
                }
            }
        }
    }

    /// `Parser.parseRequirement` (`selector.go:725-750`).
    fn parse_requirement(&mut self) -> Result<(), String> {
        let (key, op) = self.parse_key_and_infer_operator()?;
        if matches!(op, SelOp::Exists | SelOp::DoesNotExist) {
            return new_requirement(&key, op, &[]);
        }
        let op = self.parse_operator()?;
        let values = match op {
            SelOp::In | SelOp::NotIn => self.parse_values()?,
            _ => self.parse_exact_value()?,
        };
        new_requirement(&key, op, &values)
    }

    /// `Parser.parseKeyAndInferOperator` (`selector.go:754-775`).
    fn parse_key_and_infer_operator(&mut self) -> Result<(String, SelOp), String> {
        let mut op = SelOp::None;
        let (mut tok, mut lit) = self.consume(Ctx::Values);
        if tok == Tok::DoesNotExist {
            op = SelOp::DoesNotExist;
            (tok, lit) = self.consume(Ctx::Values);
        }
        if tok != Tok::Identifier {
            return Err(err_found(&lit, ", expected: identifier"));
        }
        // `validateLabelKey(literal, p.path)` with the nil path of `labels.Parse`.
        if let Some(e) = validate_label_key(&lit, "<nil>") {
            return Err(e);
        }
        let (t, _) = self.lookahead(Ctx::Values);
        if matches!(t, Tok::EndOfString | Tok::Comma) && op != SelOp::DoesNotExist {
            op = SelOp::Exists;
        }
        Ok((lit, op))
    }

    /// `Parser.parseOperator` (`selector.go:778-800`).
    fn parse_operator(&mut self) -> Result<SelOp, String> {
        let (tok, lit) = self.consume(Ctx::KeyAndOperator);
        Ok(match tok {
            Tok::In => SelOp::In,
            Tok::Equals => SelOp::Equals,
            Tok::DoubleEquals => SelOp::DoubleEquals,
            Tok::GreaterThan => SelOp::GreaterThan,
            Tok::LessThan => SelOp::LessThan,
            Tok::NotIn => SelOp::NotIn,
            Tok::NotEquals => SelOp::NotEquals,
            _ => {
                return Err(err_found(&lit, ", expected: in, notin, =, ==, !=, gt, lt"));
            }
        })
    }

    /// `Parser.parseValues` (`selector.go:803-826`).
    fn parse_values(&mut self) -> Result<Vec<String>, String> {
        let (tok, lit) = self.consume(Ctx::Values);
        if tok != Tok::OpenPar {
            return Err(err_found(&lit, " expected: '('"));
        }
        let (tok, lit) = self.lookahead(Ctx::Values);
        let lit = lit.to_owned();
        match tok {
            Tok::Identifier | Tok::Comma => {
                let s = self.parse_identifiers_list()?;
                let (t, _) = self.consume(Ctx::Values);
                if t != Tok::ClosedPar {
                    return Err(err_found(&lit, ", expected: ')'"));
                }
                Ok(s)
            }
            Tok::ClosedPar => {
                self.consume(Ctx::Values);
                Ok(vec![String::new()])
            }
            _ => Err(err_found(&lit, ", expected: ',', ')' or identifier")),
        }
    }

    /// `Parser.parseIdentifiersList` (`selector.go:829-861`); the result is
    /// a `sets.String` (sorted, deduplicated).
    fn parse_identifiers_list(&mut self) -> Result<Vec<String>, String> {
        let mut s: Vec<String> = Vec::new();
        let insert = |s: &mut Vec<String>, v: &str| {
            if let Err(i) = s.binary_search_by(|x| x.as_str().cmp(v)) {
                s.insert(i, v.to_owned());
            }
        };
        loop {
            let (tok, lit) = self.consume(Ctx::Values);
            match tok {
                Tok::Identifier => {
                    insert(&mut s, &lit);
                    let (tok2, lit2) = self.lookahead(Ctx::Values);
                    match tok2 {
                        Tok::Comma => {}
                        Tok::ClosedPar => return Ok(s),
                        _ => return Err(err_found(lit2, ", expected: ',' or ')'")),
                    }
                }
                Tok::Comma => {
                    if s.is_empty() {
                        insert(&mut s, "");
                    }
                    let (tok2, _) = self.lookahead(Ctx::Values);
                    if tok2 == Tok::ClosedPar {
                        insert(&mut s, "");
                        return Ok(s);
                    }
                    if tok2 == Tok::Comma {
                        insert(&mut s, "");
                    }
                }
                _ => return Err(err_found(&lit, ", expected: ',', or identifier")),
            }
        }
    }

    /// `Parser.parseExactValue` (`selector.go:864-877`).
    fn parse_exact_value(&mut self) -> Result<Vec<String>, String> {
        let (tok, _) = self.lookahead(Ctx::Values);
        if matches!(tok, Tok::EndOfString | Tok::Comma) {
            return Ok(vec![String::new()]);
        }
        let (tok, lit) = self.consume(Ctx::Values);
        if tok == Tok::Identifier {
            return Ok(vec![lit]);
        }
        Err(err_found(&lit, ", expected: identifier"))
    }
}

/// `found '<lit>'<tail>`: the shape of every parser diagnostic
/// (`selector.go:692-877`). Outlined so the error text is never built on the
/// accepting path.
#[cold]
#[inline(never)]
fn err_found(lit: &str, tail: &str) -> String {
    let mut s = String::with_capacity(8 + lit.len() + tail.len());
    s.push_str("found '");
    s.push_str(lit);
    s.push('\'');
    s.push_str(tail);
    s
}

/// `<prefix><msg>` for wrapped diagnostics.
#[cold]
#[inline(never)]
fn err_join(prefix: &str, msg: &str) -> String {
    let mut s = String::with_capacity(prefix.len() + msg.len());
    s.push_str(prefix);
    s.push_str(msg);
    s
}

/// `values[i]` / `values[i][key]` field paths of `NewRequirement`.
#[cold]
#[inline(never)]
fn values_path(i: usize, key: Option<&str>) -> String {
    let mut s = String::from("values[");
    s.push_str(&i.to_string());
    s.push(']');
    if let Some(k) = key {
        s.push('[');
        s.push_str(k);
        s.push(']');
    }
    s
}

/// `NewRequirement` (`selector.go:185-225`) with the nil path of
/// `labels.Parse`; `Err` is the `ToAggregate().Error()` text.
fn new_requirement(key: &str, op: SelOp, vals: &[String]) -> Result<(), String> {
    let mut errs: Vec<String> = Vec::new();
    if let Some(e) = validate_label_key(key, "key") {
        errs.push(e);
    }
    match op {
        SelOp::In | SelOp::NotIn if vals.is_empty() => errs.push(invalid_list(
            "values",
            vals,
            "for 'in', 'notin' operators, values set can't be empty",
        )),
        SelOp::Equals | SelOp::DoubleEquals | SelOp::NotEquals if vals.len() != 1 => {
            errs.push(invalid_list(
                "values",
                vals,
                "exact-match compatibility requires one single value",
            ));
        }
        SelOp::Exists | SelOp::DoesNotExist if !vals.is_empty() => errs.push(invalid_list(
            "values",
            vals,
            "values set must be empty for exists and does not exist",
        )),
        SelOp::GreaterThan | SelOp::LessThan => {
            if vals.len() != 1 {
                errs.push(invalid_list(
                    "values",
                    vals,
                    "for 'Gt', 'Lt' operators, exactly one value is required",
                ));
            }
            for (i, v) in vals.iter().enumerate() {
                if v.parse::<i64>().is_err() {
                    errs.push(invalid(
                        &values_path(i, None),
                        v,
                        "for 'Gt', 'Lt' operators, the value must be an integer",
                    ));
                }
            }
        }
        _ => {}
    }
    for (i, v) in vals.iter().enumerate() {
        let msgs = is_label_value(v);
        if !msgs.is_empty() {
            errs.push(invalid(&values_path(i, Some(key)), v, &msgs.join("; ")));
        }
    }
    match aggregate(errs) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// `field.ErrorList.ToAggregate().Error()`: duplicates dropped, one message
/// as-is, several as `[a, b]`.
fn aggregate(errs: Vec<String>) -> Option<String> {
    let mut uniq: Vec<String> = Vec::with_capacity(errs.len());
    for e in errs {
        if !uniq.contains(&e) {
            uniq.push(e);
        }
    }
    match uniq.len() {
        0 => None,
        1 => uniq.pop(),
        _ => Some(format!("[{}]", uniq.join(", "))),
    }
}

/// `field.Invalid(path, value string, detail).Error()`.
fn invalid(path: &str, value: &str, detail: &str) -> String {
    let mut s = format!("{path}: Invalid value: {}", go_quote(value));
    if !detail.is_empty() {
        s.push_str(": ");
        s.push_str(detail);
    }
    s
}

/// `field.Invalid(path, []string, detail).Error()` (JSON-rendered value).
fn invalid_list(path: &str, vals: &[String], detail: &str) -> String {
    let json: Vec<String> = vals.iter().map(|v| go_quote(v)).collect();
    format!("{path}: Invalid value: [{}]: {detail}", json.join(","))
}

/// `validateLabelKey` (`selector.go:932-937`).
fn validate_label_key(k: &str, path: &str) -> Option<String> {
    let errs = is_label_key(k);
    (!errs.is_empty()).then(|| invalid(path, k, &errs.join("; ")))
}

const LABEL_KEY_FMT: &str = "([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]";
const LABEL_KEY_ERR_MSG: &str = "must consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character";
const LABEL_VALUE_FMT: &str = "(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?";
const LABEL_VALUE_ERR_MSG: &str = "a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character";
const DNS1123_SUBDOMAIN_FMT: &str =
    "[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*";
const DNS1123_SUBDOMAIN_ERR_MSG: &str = "a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character";

/// `content.RegexError` (`pkg/api/validate/content/errors.go`).
fn regex_error(msg: &str, re: &str, examples: &[&str]) -> String {
    let mut s = String::from(msg);
    if examples.is_empty() {
        s.push_str(" (regex used for validation is '");
    } else {
        s.push_str(" (e.g. ");
        for (i, ex) in examples.iter().enumerate() {
            if i > 0 {
                s.push_str(" or ");
            }
            s.push('\'');
            s.push_str(ex);
            s.push_str("', ");
        }
        s.push_str("regex used for validation is '");
    }
    s.push_str(re);
    s.push_str("')");
    s
}

/// `^([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]$`.
fn matches_label_key_fmt(s: &str) -> bool {
    let b = s.as_bytes();
    match (b.first(), b.last()) {
        (Some(f), Some(l)) => {
            f.is_ascii_alphanumeric()
                && l.is_ascii_alphanumeric()
                && b.iter()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        }
        _ => false,
    }
}

/// `^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`.
fn matches_dns1123_subdomain_fmt(s: &str) -> bool {
    s.split('.').all(|label| {
        let b = label.as_bytes();
        let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
        match (b.first(), b.last()) {
            (Some(f), Some(l)) => alnum(f) && alnum(l) && b.iter().all(|c| alnum(c) || *c == b'-'),
            _ => false,
        }
    })
}

/// `content.IsDNS1123Subdomain`.
fn is_dns1123_subdomain(value: &str) -> Vec<String> {
    let mut errs = Vec::new();
    if value.len() > 253 {
        errs.push("must be no more than 253 bytes".to_owned());
    }
    if !matches_dns1123_subdomain_fmt(value) {
        errs.push(regex_error(
            DNS1123_SUBDOMAIN_ERR_MSG,
            DNS1123_SUBDOMAIN_FMT,
            &["example.com"],
        ));
    }
    errs
}

/// `content.IsLabelKey` (`pkg/api/validate/content/kube.go:43-73`).
fn is_label_key(value: &str) -> Vec<String> {
    let mut errs = Vec::new();
    let parts: Vec<&str> = value.split('/').collect();
    let name = match parts.as_slice() {
        [name] => *name,
        [prefix, name] => {
            if prefix.is_empty() {
                errs.push("prefix part must be non-empty".to_owned());
            } else {
                for m in is_dns1123_subdomain(prefix) {
                    errs.push(err_join("prefix part ", &m));
                }
            }
            *name
        }
        _ => {
            errs.push(format!(
                "a valid label key {} with an optional DNS subdomain prefix and '/' (e.g. 'example.com/MyName')",
                regex_error(LABEL_KEY_ERR_MSG, LABEL_KEY_FMT, &["MyName", "my.name", "123-abc"])
            ));
            return errs;
        }
    };
    if name.is_empty() {
        errs.push("name part must be non-empty".to_owned());
    } else if name.len() > 63 {
        errs.push("name part must be no more than 63 bytes".to_owned());
    }
    if !matches_label_key_fmt(name) {
        errs.push(format!(
            "name part {}",
            regex_error(
                LABEL_KEY_ERR_MSG,
                LABEL_KEY_FMT,
                &["MyName", "my.name", "123-abc"]
            )
        ));
    }
    errs
}

/// `content.IsLabelValue` (`pkg/api/validate/content/kube.go:85-94`).
fn is_label_value(value: &str) -> Vec<String> {
    let mut errs = Vec::new();
    if value.len() > 63 {
        errs.push("must be no more than 63 bytes".to_owned());
    }
    if !value.is_empty() && !matches_label_key_fmt(value) {
        errs.push(regex_error(
            LABEL_VALUE_ERR_MSG,
            LABEL_VALUE_FMT,
            &["MyValue", "my_value", "12345"],
        ));
    }
    errs
}

/// Whether a non-ASCII Unicode scalar value is printable under Go's
/// `strconv.IsPrint` (`L | M | N | P | S`, excluding `C` controls/formats/
/// unassigned/private-use and `Z` spaces/separators).
fn is_go_printable_non_ascii(c: char) -> bool {
    // Prefix with `'a'` so combining marks (`Mn`/`Mc`/`Me`) are not treated
    // as leading grapheme extenders by `str::escape_debug`.
    let mut buf = [0u8; 5];
    if let Some(first) = buf.first_mut() {
        *first = b'a';
    }
    let n = match buf.get_mut(1..) {
        Some(rest) => 1 + c.encode_utf8(rest).len(),
        None => return true,
    };
    let s = buf
        .get(..n)
        .and_then(|b| core::str::from_utf8(b).ok())
        .unwrap_or("");
    let mut esc = s.escape_debug();
    let _ = esc.next();
    esc.next() != Some('\\')
}

fn push_lower_hex(out: &mut String, v: u32, digits: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = digits;
    while i > 0 {
        i -= 1;
        let nibble = usize::try_from((v >> (i * 4)) & 0xf).unwrap_or(0);
        out.push(char::from(HEX.get(nibble).copied().unwrap_or(b'0')));
    }
}

/// Go `%q` (`strconv.Quote`, used by `field/errors.go:131`): ASCII controls
/// use Go's single-letter or `\xNN` escapes; non-printable Unicode uses
/// `\uXXXX` (BMP) or `\UXXXXXXXX` (astral).
fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                out.push_str("\\x");
                push_lower_hex(&mut out, u32::from(c), 2);
            }
            c if c.is_ascii() || is_go_printable_non_ascii(c) => out.push(c),
            c => {
                let v = u32::from(c);
                if v <= 0xffff {
                    out.push_str("\\u");
                    push_lower_hex(&mut out, v, 4);
                } else {
                    out.push_str("\\U");
                    push_lower_hex(&mut out, v, 8);
                }
            }
        }
    }
    out.push('"');
    out
}

/// The exact error message upstream `labels.Parse(input)` returns
/// (`staging/src/k8s.io/apimachinery/pkg/labels/selector.go:910-930`), or
/// `None` when upstream accepts `input`.
///
/// Empty and Kubernetes-whitespace-only inputs short-circuit with zero
/// allocations (`v1/conversion.go:226`).
#[must_use]
pub fn label_parse_error(input: &str) -> Option<String> {
    if input.is_empty() || input.bytes().all(is_whitespace) {
        return None;
    }
    let mut lexer = Lexer {
        s: input.as_bytes(),
        pos: 0,
    };
    let mut items = Vec::new();
    loop {
        let (tok, lit) = lexer.lex();
        items.push((tok, lit));
        if tok == Tok::EndOfString {
            break;
        }
    }
    Parser { items, position: 0 }.parse()
}

#[cfg(test)]
mod tests {
    use super::label_parse_error;

    /// Messages produced by upstream `labels.Parse` (apimachinery v0.37.3).
    #[test]
    fn matches_upstream_messages() {
        let cases: &[(&str, Option<&str>)] = &[
            ("", None),
            ("   ", None),
            ("env=prod,tier in (be, fe),!legacy,x", None),
            ("env==", None),
            ("x in ()", None),
            ("a in (,)", None),
            ("x>1", None),
            ("in=1", None),
            (
                "env in prod",
                Some("unable to parse requirement: found 'prod' expected: '('"),
            ),
            (
                "env in (prod",
                Some("unable to parse requirement: found '', expected: ',' or ')'"),
            ),
            (
                "env=prod,",
                Some("found '', expected: identifier after ','"),
            ),
            (
                ",env",
                Some("found ',', expected: !, identifier, or 'end of string'"),
            ),
            (
                "env=a b",
                Some("found 'b', expected: ',' or 'end of string'"),
            ),
            ("!x=1", Some("found '=', expected: ',' or 'end of string'")),
            ("a,,b", Some("found ',', expected: identifier after ','")),
            (
                "a in ,",
                Some("unable to parse requirement: found ',' expected: '('"),
            ),
            (
                "!",
                Some("unable to parse requirement: found '', expected: identifier"),
            ),
            (
                "a!",
                Some(
                    "unable to parse requirement: found '!', expected: in, notin, =, ==, !=, gt, lt",
                ),
            ),
            (
                "x in (a b)",
                Some("unable to parse requirement: found 'b', expected: ',' or ')'"),
            ),
            (
                "x>a",
                Some(
                    "unable to parse requirement: values[0]: Invalid value: \"a\": for 'Gt', 'Lt' operators, the value must be an integer",
                ),
            ),
            (
                "k=-bad",
                Some(
                    "unable to parse requirement: values[0][k]: Invalid value: \"-bad\": a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyValue',  or 'my_value',  or '12345', regex used for validation is '(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?')",
                ),
            ),
            (
                "a@=x",
                Some(
                    "unable to parse requirement: <nil>: Invalid value: \"a@\": name part must consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyName',  or 'my.name',  or '123-abc', regex used for validation is '([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]')",
                ),
            ),
            (
                "/k=1",
                Some(
                    "unable to parse requirement: <nil>: Invalid value: \"/k\": prefix part must be non-empty",
                ),
            ),
            (
                "Exa.mple/k=1",
                Some(
                    "unable to parse requirement: <nil>: Invalid value: \"Exa.mple/k\": prefix part a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')",
                ),
            ),
            (
                "foo/bar/baz=1",
                Some(
                    "unable to parse requirement: <nil>: Invalid value: \"foo/bar/baz\": a valid label key must consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyName',  or 'my.name',  or '123-abc', regex used for validation is '([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]') with an optional DNS subdomain prefix and '/' (e.g. 'example.com/MyName')",
                ),
            ),
            (
                "k=a\u{200b}b",
                Some(
                    "unable to parse requirement: values[0][k]: Invalid value: \"a\\u200bb\": a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyValue',  or 'my_value',  or '12345', regex used for validation is '(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?')",
                ),
            ),
            (
                "k=a\u{00a0}b",
                Some(
                    "unable to parse requirement: values[0][k]: Invalid value: \"a\\u00a0b\": a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyValue',  or 'my_value',  or '12345', regex used for validation is '(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?')",
                ),
            ),
            (
                "k=a\u{e0001}b",
                Some(
                    "unable to parse requirement: values[0][k]: Invalid value: \"a\\U000e0001b\": a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyValue',  or 'my_value',  or '12345', regex used for validation is '(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?')",
                ),
            ),
            (
                "k=café",
                Some(
                    "unable to parse requirement: values[0][k]: Invalid value: \"café\": a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyValue',  or 'my_value',  or '12345', regex used for validation is '(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?')",
                ),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(
                label_parse_error(input).as_deref(),
                *want,
                "input {input:?}"
            );
        }
    }
}
