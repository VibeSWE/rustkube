//! Go `encoding/json` primitives the well-known codecs need, byte-exact with
//! the encoder/decoder Kubernetes uses (`sigs.k8s.io/json`, a fork of Go's
//! `encoding/json` with case-sensitive keys and `int64`-preserving numbers):
//!
//! * [`write_str`]: HTML-safe string escaping (`\u003c`, `\u0026`, `\u2028`, ...);
//! * [`decode_str`]: string unquoting with Go's replacement rules (each invalid
//!   UTF-8 byte and each unpaired surrogate becomes U+FFFD);
//! * [`compact`]: `json.Compact` with HTML escaping, as `json.Marshal` applies
//!   to every `MarshalJSON` result (`FieldsV1`, `RawExtension`);
//! * [`canonical_any`]: decode into `interface{}` then re-encode (`Table` cells):
//!   sorted object keys (last duplicate wins), integers kept as `int64`, other
//!   numbers as `float64` in Go's shortest formatting.
//!
//! Every scanner here is iterative with an explicit stack bounded by Go's
//! `maxNestingDepth` (10 000), so hostile nesting cannot overflow the 512 KiB
//! worker stacks.

use std::borrow::Cow;
use std::io::Write as _;

use super::error::{Error, ErrorKind, err};

/// Go `encoding/json` `maxNestingDepth`.
pub(crate) const MAX_DEPTH: usize = 10_000;

const HEX: &[u8; 16] = b"0123456789abcdef";

#[cold]
#[inline(never)]
fn syntax(what: &'static str) -> Error {
    err(ErrorKind::Json, what)
}

#[inline]
fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

#[inline]
pub(crate) fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while b.get(i).copied().is_some_and(is_ws) {
        i += 1;
    }
    i
}

#[inline]
fn push_u00(out: &mut Vec<u8>, c: u8) {
    out.extend_from_slice(b"\\u00");
    out.push(HEX.get(usize::from(c >> 4)).copied().unwrap_or(b'0'));
    out.push(HEX.get(usize::from(c & 0xf)).copied().unwrap_or(b'0'));
}

/// Appends `strconv.FormatInt(v, 10)` without allocating.
pub(crate) fn write_int(v: i64, out: &mut Vec<u8>) {
    if v < 0 {
        out.push(b'-');
    }
    let mut u = v.unsigned_abs();
    let mut buf = [0_u8; 20];
    let mut at = buf.len();
    while at > 0 {
        at -= 1;
        if let Some(slot) = buf.get_mut(at) {
            *slot = b'0' + (u % 10) as u8;
        }
        u /= 10;
        if u == 0 {
            break;
        }
    }
    out.extend_from_slice(buf.get(at..).unwrap_or_default());
}

/// Appends `s` as a JSON string exactly like Go's HTML-safe `encoding/json`.
pub(crate) fn write_str(s: &str, out: &mut Vec<u8>) {
    write_bytes_str(s.as_bytes(), out);
}

/// Appends the Go `string` holding raw bytes `b` as a JSON string, exactly like
/// Go's HTML-safe `encoding/json` (`encodeState.string`): every byte of an
/// invalid UTF-8 sequence becomes the six characters `\ufffd`, `<`, `>`, `&`,
/// U+2028 and U+2029 are `\u`-escaped, and control bytes use the short
/// escapes or `\u00XX`.
pub(crate) fn write_bytes_str(b: &[u8], out: &mut Vec<u8>) {
    out.reserve(b.len() + 2);
    out.push(b'"');
    let mut start = 0;
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c >= 0x80 {
            // Validate one UTF-8 sequence; Go replaces each bad byte separately.
            let chunk = b.get(i..(i + 4).min(b.len())).unwrap_or_default();
            let n = match std::str::from_utf8(chunk) {
                Ok(s) => s.chars().next().map_or(1, char::len_utf8),
                Err(e) if e.valid_up_to() > 0 => {
                    let ok = chunk.get(..e.valid_up_to()).unwrap_or_default();
                    std::str::from_utf8(ok)
                        .ok()
                        .and_then(|s| s.chars().next())
                        .map_or(0, char::len_utf8)
                }
                Err(_) => 0,
            };
            let esc: Option<&[u8]> = match (n, b.get(i + 1), b.get(i + 2)) {
                (0, _, _) => Some(b"\\ufffd"),
                (3, Some(&0x80), Some(&0xa8)) if c == 0xe2 => Some(b"\\u2028"),
                (3, Some(&0x80), Some(&0xa9)) if c == 0xe2 => Some(b"\\u2029"),
                _ => None,
            };
            if let Some(e) = esc {
                out.extend_from_slice(b.get(start..i).unwrap_or_default());
                out.extend_from_slice(e);
                i += n.max(1);
                start = i;
            } else {
                i += n;
            }
            continue;
        }
        let esc: Option<&[u8]> = match c {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x0c => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x00..=0x1f | b'<' | b'>' | b'&' => Some(b""),
            _ => None,
        };
        if let Some(e) = esc {
            out.extend_from_slice(b.get(start..i).unwrap_or_default());
            if e.is_empty() {
                push_u00(out, c);
            } else {
                out.extend_from_slice(e);
            }
            start = i + 1;
        }
        i += 1;
    }
    out.extend_from_slice(b.get(start..).unwrap_or_default());
    out.push(b'"');
}

fn hex4(b: &[u8], i: usize) -> Option<u32> {
    let h = b.get(i..i + 4)?;
    let mut v = 0u32;
    for &c in h {
        v = v * 16 + char::from(c).to_digit(16)?;
    }
    Some(v)
}

/// Decodes the JSON string starting at `b[start] == b'"'` into `out`; returns
/// the index just past the closing quote.
pub(crate) fn decode_str(b: &[u8], start: usize, out: &mut String) -> Result<usize, Error> {
    if b.get(start) != Some(&b'"') {
        return Err(syntax("expected a JSON string"));
    }
    let mut i = start + 1;
    loop {
        let rest = b.get(i..).unwrap_or_default();
        let n = rest
            .iter()
            .position(|&c| c == b'"' || c == b'\\' || !(0x20..0x80).contains(&c))
            .ok_or_else(|| syntax("unterminated JSON string"))?;
        // ASCII run: always valid UTF-8.
        let run = rest.get(..n).unwrap_or_default();
        let Ok(text) = std::str::from_utf8(run) else {
            return Err(syntax("invalid string"));
        };
        out.push_str(text);
        i += n;
        let Some(&c) = b.get(i) else {
            return Err(syntax("unterminated JSON string"));
        };
        match c {
            b'"' => return Ok(i + 1),
            b'\\' => {
                let e = b.get(i + 1).copied().unwrap_or(0);
                i += 2;
                let ch = match e {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{8}',
                    b'f' => '\u{c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let r = hex4(b, i).ok_or_else(|| syntax("invalid \\u escape"))?;
                        i += 4;
                        if (0xd800..0xe000).contains(&r) {
                            let pair = (r < 0xdc00)
                                .then(|| {
                                    (b.get(i..i + 2) == Some(b"\\u"))
                                        .then(|| hex4(b, i + 2))
                                        .flatten()
                                })
                                .flatten()
                                .filter(|lo| (0xdc00..0xe000).contains(lo));
                            if let Some(lo) = pair {
                                i += 6;
                                char::from_u32(0x10000 + ((r - 0xd800) << 10) + (lo - 0xdc00))
                                    .unwrap_or('\u{fffd}')
                            } else {
                                '\u{fffd}'
                            }
                        } else {
                            char::from_u32(r).unwrap_or('\u{fffd}')
                        }
                    }
                    _ => return Err(syntax("invalid escape in JSON string")),
                };
                out.push(ch);
            }
            0x00..=0x1f => return Err(syntax("control character in JSON string")),
            _ => {
                let chunk = b.get(i..(i + 4).min(b.len())).unwrap_or_default();
                let valid = match std::str::from_utf8(chunk) {
                    Ok(s) => s,
                    Err(e) => std::str::from_utf8(chunk.get(..e.valid_up_to()).unwrap_or_default())
                        .unwrap_or_default(),
                };
                if let Some(ch) = valid.chars().next() {
                    out.push(ch);
                    i += ch.len_utf8();
                } else {
                    out.push('\u{fffd}');
                    i += 1;
                }
            }
        }
    }
}

/// The bytes of a JSON string token `raw` (the whole input, quotes included),
/// borrowed when it has no escapes. Used by the time/duration parsers, whose
/// grammars are ASCII-only, so invalid UTF-8 (which Go would replace with
/// U+FFFD) is rejected by the grammar either way.
pub(crate) fn str_token(raw: &[u8]) -> Result<Cow<'_, [u8]>, Error> {
    let inner = raw
        .strip_prefix(b"\"")
        .and_then(|r| r.strip_suffix(b"\""))
        .ok_or_else(|| syntax("expected a JSON string"))?;
    if inner.iter().all(|&c| c != b'"' && c != b'\\' && c >= 0x20) {
        return Ok(Cow::Borrowed(inner));
    }
    let mut s = String::new();
    let end = decode_str(raw, 0, &mut s)?;
    if end != raw.len() {
        return Err(syntax("invalid JSON string"));
    }
    Ok(Cow::Owned(s.into_bytes()))
}

/// End of the JSON number at `b[i]` (Go scanner grammar), if any.
pub(crate) fn scan_number(b: &[u8], mut i: usize) -> Option<usize> {
    let digit = |b: &[u8], i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    if b.get(i) == Some(&b'-') {
        i += 1;
    }
    match b.get(i)? {
        b'0' => i += 1,
        b'1'..=b'9' => {
            while digit(b, i) {
                i += 1;
            }
        }
        _ => return None,
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        if !digit(b, i) {
            return None;
        }
        while digit(b, i) {
            i += 1;
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !digit(b, i) {
            return None;
        }
        while digit(b, i) {
            i += 1;
        }
    }
    Some(i)
}

fn scan_string(b: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    loop {
        match *b.get(i)? {
            b'"' => return Some(i + 1),
            b'\\' => match *b.get(i + 1)? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 2,
                b'u' => {
                    hex4(b, i + 2)?;
                    i += 6;
                }
                _ => return None,
            },
            0x00..=0x1f => return None,
            _ => i += 1,
        }
    }
}

fn scan_literal(b: &[u8], i: usize) -> Option<usize> {
    let lit: &[u8] = match b.get(i)? {
        b't' => b"true",
        b'f' => b"false",
        b'n' => b"null",
        _ => return None,
    };
    (b.get(i..i + lit.len())? == lit).then_some(i + lit.len())
}

/// `string ':'` at `b[i]` (whitespace already skipped); returns the index of
/// the member value (whitespace skipped).
fn scan_key(b: &[u8], i: usize) -> Option<usize> {
    if b.get(i) != Some(&b'"') {
        return None;
    }
    let i = skip_ws(b, scan_string(b, i)?);
    (b.get(i) == Some(&b':')).then(|| skip_ws(b, i + 1))
}

/// True when `raw` is exactly one valid JSON value (surrounding whitespace
/// allowed), like Go's `json.Valid`.
pub(crate) fn valid(raw: &[u8]) -> bool {
    let mut stack: Vec<u8> = Vec::new();
    let mut i = skip_ws(raw, 0);
    'value: loop {
        let Some(&c) = raw.get(i) else {
            return false;
        };
        match c {
            b'{' | b'[' => {
                if stack.len() >= MAX_DEPTH {
                    return false;
                }
                let close = if c == b'{' { b'}' } else { b']' };
                i = skip_ws(raw, i + 1);
                if raw.get(i) == Some(&close) {
                    i += 1;
                } else {
                    stack.push(c);
                    if c == b'{' {
                        let Some(n) = scan_key(raw, i) else {
                            return false;
                        };
                        i = n;
                    }
                    continue 'value;
                }
            }
            b'"' => match scan_string(raw, i) {
                Some(n) => i = n,
                None => return false,
            },
            b't' | b'f' | b'n' => match scan_literal(raw, i) {
                Some(n) => i = n,
                None => return false,
            },
            _ => match scan_number(raw, i) {
                Some(n) => i = n,
                None => return false,
            },
        }
        // A value ended: close containers until another value is expected.
        loop {
            i = skip_ws(raw, i);
            let Some(&top) = stack.last() else {
                return i == raw.len();
            };
            match (raw.get(i), top) {
                (Some(b','), b'[') => {
                    i = skip_ws(raw, i + 1);
                    continue 'value;
                }
                (Some(b','), _) => {
                    let Some(n) = scan_key(raw, skip_ws(raw, i + 1)) else {
                        return false;
                    };
                    i = n;
                    continue 'value;
                }
                (Some(b']'), b'[') | (Some(b'}'), b'{') => {
                    stack.pop();
                    i += 1;
                }
                _ => return false,
            }
        }
    }
}

/// Go `json.Compact` with HTML escaping (what `json.Marshal` does to the bytes
/// a `MarshalJSON` method returns): validates `raw`, drops insignificant
/// whitespace, escapes `<`, `>`, `&`, U+2028 and U+2029, and copies every
/// other byte verbatim.
pub(crate) fn compact(raw: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if !valid(raw) {
        return Err(syntax("invalid JSON in raw value"));
    }
    out.reserve(raw.len());
    let (mut in_str, mut esc) = (false, false);
    let mut k = 0;
    while let Some(&c) = raw.get(k) {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
        } else if is_ws(c) {
            k += 1;
            continue;
        } else if c == b'"' {
            in_str = true;
        }
        match c {
            b'<' | b'>' | b'&' => push_u00(out, c),
            0xe2 if raw.get(k + 1) == Some(&0x80)
                && matches!(raw.get(k + 2), Some(0xa8 | 0xa9)) =>
            {
                out.extend_from_slice(if raw.get(k + 2) == Some(&0xa8) {
                    b"\\u2028"
                } else {
                    b"\\u2029"
                });
                k += 3;
                continue;
            }
            _ => out.push(c),
        }
        k += 1;
    }
    Ok(())
}

/// Appends `f` the way Go's `encoding/json` float64 encoder does: shortest
/// round-trip digits, `'f'` format for `1e-6 <= |f| < 1e21`, else `'e'` with
/// `e-07` cleaned up to `e-7`.
///
/// Go's shortest formatter (`strconv` Ryū) breaks an exact tie between two
/// equally short, equally close digit strings towards the **even** last digit,
/// whereas Rust's breaks it upwards: `1000000000000000.25` prints as
/// `1000000000000000.2` in Go (and here), not `...0.3`.
pub(crate) fn write_go_float(f: f64, out: &mut Vec<u8>) {
    let mut sci = Vec::with_capacity(32);
    // `io::Write` on `Vec<u8>` is infallible.
    drop(write!(sci, "{f:e}"));
    let (neg, body) = match sci.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, &sci[..]),
    };
    let at = body.iter().position(|&c| c == b'e').unwrap_or(body.len());
    let mut digits: Vec<u8> = body
        .get(..at)
        .unwrap_or_default()
        .iter()
        .copied()
        .filter(u8::is_ascii_digit)
        .collect();
    let exp: i32 = std::str::from_utf8(body.get(at + 1..).unwrap_or_default())
        .ok()
        .and_then(|e| e.parse().ok())
        .unwrap_or(0);
    round_tie_to_even(f, &mut digits, exp);
    if neg {
        out.push(b'-');
    }
    let abs = f.abs();
    if abs != 0.0 && !(1e-6..1e21).contains(&abs) {
        let (first, rest) = digits.split_first().unwrap_or((&b'0', &[]));
        out.push(*first);
        if !rest.is_empty() {
            out.push(b'.');
            out.extend_from_slice(rest);
        }
        out.push(b'e');
        if exp < 0 {
            // `io::Write` on `Vec<u8>` is infallible.
            drop(write!(out, "-{}", exp.unsigned_abs()));
        } else {
            // `io::Write` on `Vec<u8>` is infallible.
            drop(write!(out, "+{exp:02}"));
        }
    } else if exp < 0 {
        out.extend_from_slice(b"0.");
        out.resize(out.len() + (exp.unsigned_abs() - 1) as usize, b'0');
        out.extend_from_slice(&digits);
    } else {
        let int_len = usize::try_from(exp).unwrap_or(0) + 1;
        let (int, frac) = digits.split_at(int_len.min(digits.len()));
        out.extend_from_slice(int);
        out.resize(out.len() + (int_len - int.len()), b'0');
        if !frac.is_empty() {
            out.push(b'.');
            out.extend_from_slice(frac);
        }
    }
}

/// Rewrites Rust's shortest `digits × 10^(exp - len + 1)` of `f` to Go's choice
/// when another digit string of the same length (last digit ±1, even) also
/// round-trips and `f` lies **exactly** halfway between the two.
fn round_tie_to_even(f: f64, digits: &mut [u8], exp: i32) {
    let Some(last) = digits.last().copied() else {
        return;
    };
    if (last - b'0') % 2 == 0 {
        return;
    }
    let Ok(digits_len) = i64::try_from(digits.len()) else {
        return;
    };
    let point = i64::from(exp) - digits_len + 1;
    for alt in [last - 1, last + 1] {
        if alt > b'9' {
            continue;
        }
        let mut cand = digits.to_vec();
        if let Some(l) = cand.last_mut() {
            *l = alt;
        }
        let text = format!("{}e{point}", String::from_utf8_lossy(&cand));
        if text.parse::<f64>().ok() != Some(f.abs()) {
            continue;
        }
        // Exact decimal expansion of |f| (a binary64 never needs more than
        // 767 significant digits): a tie is the lower candidate followed by a
        // single `5` and nothing else.
        let exact = format!("{:.800e}", f.abs());
        let mantissa: Vec<u8> = exact
            .split('e')
            .next()
            .unwrap_or_default()
            .bytes()
            .filter(u8::is_ascii_digit)
            .collect();
        let n = digits.len();
        let tie = {
            let low: &[u8] = if alt < last { &cand } else { digits };
            mantissa.get(..n) == Some(low)
                && mantissa.get(n) == Some(&b'5')
                && mantissa
                    .get(n + 1..)
                    .is_some_and(|t| t.iter().all(|&c| c == b'0'))
        };
        if tie {
            digits.copy_from_slice(&cand);
            return;
        }
    }
}

/// Re-encodes one JSON number token like `sigs.k8s.io/json` decoding into
/// `interface{}` with `PreserveInts`, then `json.Marshal`.
fn canonical_number(tok: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let Ok(text) = std::str::from_utf8(tok) else {
        return Err(syntax("invalid number"));
    };
    if tok.iter().all(|&c| c == b'-' || c.is_ascii_digit()) {
        if let Ok(v) = text.parse::<i64>() {
            // `io::Write` on `Vec<u8>` is infallible.
            drop(write!(out, "{v}"));
            return Ok(());
        }
    }
    let Ok(f) = text.parse::<f64>() else {
        return Err(syntax("invalid number"));
    };
    if !f.is_finite() {
        return Err(syntax("number out of range for float64"));
    }
    write_go_float(f, out);
    Ok(())
}

// ---------------------------------------------------------------------------
// Linear-time `interface{}` re-encoding.
// ---------------------------------------------------------------------------

/// Byte range into one of [`Tree`]'s arenas (`u32` keeps an [`Entry`] at 20 B).
type Span = (u32, u32);

/// A decoded value: a finished scalar (its final JSON bytes in `leaves`) or a
/// container (its members in `kids`).
#[derive(Clone, Copy)]
enum Item {
    Leaf(Span),
    Arr(Span),
    Obj(Span),
}

/// One container member: the object key (decoded bytes in `keys`; unused in
/// arrays) and the value.
#[derive(Clone, Copy)]
struct Entry {
    key: Span,
    item: Item,
}

const _: () = assert!(core::mem::size_of::<Entry>() <= 20);

/// An open container: where its members start in `pending`, whether it is an
/// object, and the key it sits under in its own parent.
struct Open {
    obj: bool,
    start: usize,
    key: Span,
}

/// What [`Tree::close`] does with duplicate object keys.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dups {
    /// `encoding/json` into `map[string]interface{}`: the last one wins.
    LastWins,
    /// apimachinery CBOR (`DupMapKeyEnforcedAPF`): reject.
    Reject,
}

/// Go `interface{}` built from a decoder's events, then `json.Marshal`ed.
///
/// Every scalar's final JSON bytes are written exactly once into `leaves` and
/// copied exactly once into the output; containers only move fixed-size
/// [`Entry`]s (each once, from `pending` to `kids`). Total work is therefore
/// `O(input + members · log members)` regardless of nesting: a 4 MiB string
/// under 9 999 arrays costs the same as the bare string, where re-serialising
/// each finished child into its parent (the naive approach) costs
/// `O(depth × payload)`.
#[derive(Default)]
pub(crate) struct Tree {
    leaves: Vec<u8>,
    keys: Vec<u8>,
    kids: Vec<Entry>,
    pending: Vec<Entry>,
    open: Vec<Open>,
    next_key: Span,
}

fn span(start: usize, end: usize) -> Result<Span, Error> {
    match (u32::try_from(start), u32::try_from(end)) {
        (Ok(a), Ok(b)) => Ok((a, b)),
        _ => Err(syntax("value too large to re-encode")),
    }
}

fn at(buf: &[u8], s: Span) -> &[u8] {
    buf.get(s.0 as usize..s.1 as usize).unwrap_or_default()
}

impl Tree {
    /// A tree sized for an input of `len` bytes.
    pub(crate) fn with_capacity(len: usize) -> Self {
        Self {
            leaves: Vec::with_capacity(len),
            ..Self::default()
        }
    }

    /// Number of open containers.
    pub(crate) fn depth(&self) -> usize {
        self.open.len()
    }

    /// Whether the innermost open container is an object (`None` at top level).
    pub(crate) fn in_object(&self) -> Option<bool> {
        self.open.last().map(|o| o.obj)
    }

    /// Sets the key of the next value (inside an object).
    pub(crate) fn key(&mut self, k: &[u8]) -> Result<(), Error> {
        let start = self.keys.len();
        self.keys.extend_from_slice(k);
        self.next_key = span(start, self.keys.len())?;
        Ok(())
    }

    /// Adds one scalar whose final JSON encoding `write` appends.
    pub(crate) fn leaf(&mut self, write: impl FnOnce(&mut Vec<u8>)) -> Result<(), Error> {
        let start = self.leaves.len();
        write(&mut self.leaves);
        let item = Item::Leaf(span(start, self.leaves.len())?);
        self.push(item);
        Ok(())
    }

    fn push(&mut self, item: Item) {
        let key = std::mem::take(&mut self.next_key);
        self.pending.push(Entry { key, item });
    }

    /// Opens an array or object (its members follow).
    pub(crate) fn open(&mut self, obj: bool) {
        let key = std::mem::take(&mut self.next_key);
        self.open.push(Open {
            obj,
            start: self.pending.len(),
            key,
        });
    }

    /// Closes the innermost container: object members are sorted by key
    /// (Go's map encoder order) and de-duplicated per `dups`.
    pub(crate) fn close(&mut self, dups: Dups) -> Result<(), Error> {
        let Some(o) = self.open.pop() else {
            return Err(syntax("internal: unbalanced container"));
        };
        let first = self.kids.len();
        if o.obj {
            let keys = &self.keys;
            if let Some(members) = self.pending.get_mut(o.start..) {
                // Stable: equal keys keep input order, so the last one is last.
                members.sort_by(|a, b| at(keys, a.key).cmp(at(keys, b.key)));
            }
            let mut members = self.pending.get(o.start..).unwrap_or_default().iter();
            let mut cur = members.next();
            while let Some(e) = cur {
                let next = members.next();
                let dup = next.is_some_and(|n| at(keys, n.key) == at(keys, e.key));
                if !dup {
                    self.kids.push(*e);
                } else if dups == Dups::Reject {
                    return Err(super::error::err(
                        ErrorKind::Cbor,
                        "cbor: found duplicate map key",
                    ));
                }
                cur = next;
            }
        } else {
            self.kids
                .extend_from_slice(self.pending.get(o.start..).unwrap_or_default());
        }
        self.pending.truncate(o.start);
        let s = span(first, self.kids.len())?;
        self.next_key = o.key;
        self.push(if o.obj { Item::Obj(s) } else { Item::Arr(s) });
        Ok(())
    }

    /// Appends `json.Marshal` of the single finished top-level value.
    pub(crate) fn finish(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let (Some(root), 1, true) = (
            self.pending.first(),
            self.pending.len(),
            self.open.is_empty(),
        ) else {
            return Err(syntax("internal: incomplete value"));
        };
        // (is object, first member, next member, end) per open container.
        let mut stack: Vec<(bool, u32, u32, u32)> = Vec::new();
        let mut next = Some(root.item);
        loop {
            match next.take() {
                Some(Item::Leaf(s)) => out.extend_from_slice(at(&self.leaves, s)),
                Some(Item::Arr(s)) => {
                    out.push(b'[');
                    stack.push((false, s.0, s.0, s.1));
                }
                Some(Item::Obj(s)) => {
                    out.push(b'{');
                    stack.push((true, s.0, s.0, s.1));
                }
                None => {}
            }
            let Some(top) = stack.last_mut() else {
                return Ok(());
            };
            let (obj, first, cur, end) = *top;
            if cur == end {
                out.push(if obj { b'}' } else { b']' });
                stack.pop();
                continue;
            }
            top.2 += 1;
            if cur != first {
                out.push(b',');
            }
            let Some(e) = self.kids.get(cur as usize) else {
                return Err(syntax("internal: dangling member"));
            };
            if obj {
                write_bytes_str(at(&self.keys, e.key), out);
                out.push(b':');
            }
            next = Some(e.item);
        }
    }
}

/// Reads the object key at `b[i]` (whitespace skipped) and the `:` after it.
fn read_key(b: &[u8], i: usize, scratch: &mut String) -> Result<usize, Error> {
    scratch.clear();
    let i = skip_ws(b, decode_str(b, i, scratch)?);
    if b.get(i) != Some(&b':') {
        return Err(syntax("expected ':' after object key"));
    }
    Ok(skip_ws(b, i + 1))
}

/// Decodes `raw` into Go `interface{}` (`sigs.k8s.io/json` with preserved
/// ints) and appends its `json.Marshal` encoding to `out`, in time linear in
/// `raw.len()` (see [`Tree`]).
pub(crate) fn canonical_any(raw: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let mut t = Tree::with_capacity(raw.len());
    let mut s = String::new();
    let mut i = skip_ws(raw, 0);
    loop {
        // Parse one value; containers open a frame and loop back here.
        let Some(&c) = raw.get(i) else {
            return Err(syntax("unexpected end of JSON input"));
        };
        match c {
            b'{' | b'[' => {
                if t.depth() >= MAX_DEPTH {
                    return Err(syntax("exceeded max depth"));
                }
                let close = if c == b'{' { b'}' } else { b']' };
                i = skip_ws(raw, i + 1);
                if raw.get(i) == Some(&close) {
                    t.leaf(|o| o.extend_from_slice(if c == b'{' { b"{}" } else { b"[]" }))?;
                    i += 1;
                } else {
                    t.open(c == b'{');
                    if c == b'{' {
                        i = read_key(raw, i, &mut s)?;
                        t.key(s.as_bytes())?;
                    }
                    continue;
                }
            }
            b'"' => {
                s.clear();
                i = decode_str(raw, i, &mut s)?;
                t.leaf(|o| write_str(&s, o))?;
            }
            b't' | b'f' | b'n' => {
                let n = scan_literal(raw, i).ok_or_else(|| syntax("invalid literal"))?;
                t.leaf(|o| o.extend_from_slice(raw.get(i..n).unwrap_or_default()))?;
                i = n;
            }
            _ => {
                let n = scan_number(raw, i).ok_or_else(|| syntax("invalid character"))?;
                let mut res = Ok(());
                t.leaf(|o| res = canonical_number(raw.get(i..n).unwrap_or_default(), o))?;
                res?;
                i = n;
            }
        }
        // A value ended: close containers until another value is expected.
        loop {
            i = skip_ws(raw, i);
            let next = raw.get(i).copied();
            match (t.in_object(), next) {
                (None, _) => {
                    if i != raw.len() {
                        return Err(syntax("invalid character after top-level value"));
                    }
                    return t.finish(out);
                }
                (Some(false), Some(b',')) => {
                    i = skip_ws(raw, i + 1);
                    break;
                }
                (Some(true), Some(b',')) => {
                    i = read_key(raw, skip_ws(raw, i + 1), &mut s)?;
                    t.key(s.as_bytes())?;
                    break;
                }
                (Some(false), Some(b']')) | (Some(true), Some(b'}')) => {
                    i += 1;
                    t.close(Dups::LastWins)?;
                }
                (Some(false), _) => return Err(syntax("expected ',' or ']'")),
                (Some(true), _) => return Err(syntax("expected ',' or '}'")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nest(n: usize) -> String {
        let mut v = "[".repeat(n);
        v.push_str(&"]".repeat(n));
        v
    }

    fn s(v: &str) -> String {
        let mut o = Vec::new();
        write_str(v, &mut o);
        String::from_utf8(o).unwrap()
    }

    fn any(v: &str) -> Result<String, Error> {
        let mut o = Vec::new();
        canonical_any(v.as_bytes(), &mut o).map(|()| String::from_utf8(o).unwrap())
    }

    #[test]
    fn go_string_escaping() {
        assert_eq!(s("a<b>&c"), r#""a\u003cb\u003e\u0026c""#);
        assert_eq!(s("\u{2028}\u{2029}"), r#""\u2028\u2029""#);
        assert_eq!(
            s("\"\\\n\r\t\u{8}\u{c}\u{1}\u{7f}µ"),
            "\"\\\"\\\\\\n\\r\\t\\b\\f\\u0001\u{7f}µ\""
        );
    }

    #[test]
    fn go_string_decoding() {
        let d = |raw: &[u8]| {
            let mut o = String::new();
            decode_str(raw, 0, &mut o).map(|_| o)
        };
        assert_eq!(d(br#""a\u00e9\ud83d\ude00\/""#).unwrap(), "aé😀/");
        assert_eq!(d(br#""\ud83d\u0041""#).unwrap(), "\u{fffd}A");
        assert_eq!(d(br#""\ude00""#).unwrap(), "\u{fffd}");
        assert_eq!(d(b"\"\xe2\x82A\"").unwrap(), "\u{fffd}\u{fffd}A");
        assert_eq!(d(b"\"\xf0\x9f\x98\x80\"").unwrap(), "😀");
        assert!(d(b"\"\x01\"").is_err());
        assert!(d(br#""\'""#).is_err());
        assert!(d(br#""abc"#).is_err());
    }

    #[test]
    fn validity_and_depth() {
        for ok in [
            "0",
            " {\"a\": [1, 2.5e-3, true, null, \"x\"]} ",
            "[]",
            "{}",
            "-0.0E+1",
        ] {
            assert!(valid(ok.as_bytes()), "{ok}");
        }
        for bad in [
            "",
            "01",
            "[1,]",
            "{\"a\"}",
            "{\"a\":1,}",
            "tru",
            "1 2",
            "[",
            "\"\\x\"",
            "-",
        ] {
            assert!(!valid(bad.as_bytes()), "{bad}");
        }
        let deep_ok = nest(MAX_DEPTH);
        assert!(valid(deep_ok.as_bytes()));
        let deep_bad = nest(MAX_DEPTH + 1);
        assert!(!valid(deep_bad.as_bytes()));
    }

    #[test]
    fn compact_like_go() {
        let mut o = Vec::new();
        compact(b" { \"a\" : \"<x y>\" , \"b\":[ 1 , 2 ] } ", &mut o).unwrap();
        assert_eq!(o, br#"{"a":"\u003cx y\u003e","b":[1,2]}"#);
        assert!(compact(b"{", &mut Vec::new()).is_err());
    }

    #[test]
    fn any_canonicalisation() {
        assert_eq!(
            any(r#"{"b":1,"a":[1.0,-0,1e2,1.5e-7,1e21,12345678901234567890],"a":2}"#).unwrap(),
            r#"{"a":2,"b":1}"#
        );
        assert_eq!(
            any("[1.0,-0,1e2,1.5e-7,1e21,12345678901234567890,-0.0,0.000001]").unwrap(),
            "[1,0,100,1.5e-7,1e+21,12345678901234567000,-0,0.000001]"
        );
        assert_eq!(any(r#" "\u003c" "#).unwrap(), r#""\u003c""#);
        assert_eq!(any("[[],{}]").unwrap(), "[[],{}]");
        assert!(any("1e400").is_err());
        assert!(any("[1,]").is_err());
        let deep = nest(MAX_DEPTH + 1);
        assert!(any(&deep).is_err());
    }

    #[test]
    fn go_float_format() {
        let f = |v: f64| {
            let mut o = Vec::new();
            write_go_float(v, &mut o);
            String::from_utf8(o).unwrap()
        };
        assert_eq!(f(1e-7), "1e-7");
        assert_eq!(f(1.234e-10), "1.234e-10");
        assert_eq!(f(1e100), "1e+100");
        assert_eq!(f(123.456), "123.456");
        assert_eq!(f(1e20), "100000000000000000000");
        assert_eq!(f(0.0), "0");
        assert_eq!(f(-0.0), "-0");
        assert_eq!(f(1e21), "1e+21");
        assert_eq!(f(1e22), "1e+22");
        assert_eq!(f(5e-324), "5e-324");
        assert_eq!(f(1e-6), "0.000001");
        assert_eq!(f(0.1), "0.1");
        assert_eq!(f(123.0), "123");
    }

    /// Exact shortest-digit ties go to the even digit (Go `strconv` Ryū),
    /// not up (Rust's formatter).
    #[test]
    fn go_float_ties_round_half_to_even() {
        let f = |v: f64| {
            let mut o = Vec::new();
            write_go_float(v, &mut o);
            String::from_utf8(o).unwrap()
        };
        // 1e15 + k/4 is exact in f64 (ulp 0.125); built arithmetically so
        // the literals stay within clippy's `excessive_precision`.
        let base = 1e15;
        assert_eq!(f(base + 0.25), "1000000000000000.2");
        assert_eq!(f(-(base + 0.25)), "-1000000000000000.2");
        assert_eq!(f(base + 0.75), "1000000000000000.8");
        // Not a tie: 0.3 is the closest shortest form.
        assert_eq!(f(0.3), "0.3");
        assert_eq!(any("1000000000000000.25").unwrap(), "1000000000000000.2");
    }

    /// Deep nesting around a large payload costs O(input), not
    /// O(depth × payload): each byte is decoded once and copied once.
    #[test]
    fn deep_nesting_is_linear_time() {
        let depth = 9_999;
        let payload = "x".repeat(256 * 1024);
        let arrays = format!("{}\"{payload}\"{}", "[".repeat(depth), "]".repeat(depth));
        let big = "y".repeat(4 << 20);
        let objects = format!("{}\"{big}\"{}", r#"{"a":"#.repeat(depth), "}".repeat(depth));
        let start = std::time::Instant::now();
        assert_eq!(any(&arrays).unwrap(), arrays);
        assert_eq!(any(&objects).unwrap(), objects);
        // Quadratic re-copying would move ~2.6 GB + ~42 GB here.
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    }

    #[test]
    fn utf8_bytes_escape_like_go() {
        let b = |v: &[u8]| {
            let mut o = Vec::new();
            write_bytes_str(v, &mut o);
            String::from_utf8(o).unwrap()
        };
        assert_eq!(b(b"a\xffb"), r#""a\ufffdb""#);
        assert_eq!(b(b"\xe2\x82A"), r#""\ufffd\ufffdA""#);
        assert_eq!(b(b"\xed\xa0\x80"), r#""\ufffd\ufffd\ufffd""#);
        assert_eq!(b("é\u{2028}<".as_bytes()), r#""é\u2028\u003c""#);
    }
}
