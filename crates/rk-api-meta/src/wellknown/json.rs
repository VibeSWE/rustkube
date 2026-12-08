//! Go `encoding/json` primitives the well-known codecs need, byte-exact with
//! the encoder/decoder Kubernetes uses (`sigs.k8s.io/json`, a fork of Go's
//! `encoding/json` with case-sensitive keys and `int64`-preserving numbers):
//!
//! * [`write_str`]: HTML-safe string escaping (`\u003c`, `\u0026`, `\u2028`, ...);
//! * [`decode_str`]: string unquoting with Go's replacement rules (each invalid
//!   UTF-8 byte and each unpaired surrogate becomes U+FFFD);
//! * [`compact`]: `json.Compact` with HTML escaping, as `json.Marshal` applies
//!   to every `MarshalJSON` result (`FieldsV1`, `RawExtension`);
//! * [`canonical_any_bounded`]: budget-bounded decode into `interface{}` then
//!   re-encode (`Table` cells): sorted object keys (last duplicate wins),
//!   integers kept as `int64`, other numbers as `float64` in Go's shortest
//!   formatting.
//!
//! Every scanner here is iterative with an explicit stack bounded by Go's
//! `maxNestingDepth` (10 000), so hostile nesting cannot overflow the 512 KiB
//! worker stacks.

use std::borrow::Cow;
use std::cmp::Ordering;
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

#[cold]
#[inline(never)]
fn budget_exceeded() -> Error {
    err(
        ErrorKind::BudgetExceeded,
        "canonical JSON exceeds byte budget",
    )
}

#[cold]
#[inline(never)]
fn oom(e: &std::collections::TryReserveError) -> Error {
    err(
        ErrorKind::Json,
        format!("out of memory canonicalizing JSON: {e}"),
    )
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

/// Trims leading and trailing JSON whitespace (`' '`, `'\t'`, `'\n'`, `'\r'`).
#[inline]
pub(crate) fn trim_ws(b: &[u8]) -> &[u8] {
    let start = skip_ws(b, 0);
    let mut end = b.len();
    while end > start && b.get(end - 1).copied().is_some_and(is_ws) {
        end -= 1;
    }
    b.get(start..end).unwrap_or_default()
}

#[inline]
fn push_u00(out: &mut Vec<u8>, c: u8) {
    out.extend_from_slice(b"\\u00");
    out.push(HEX.get(usize::from(c >> 4)).copied().unwrap_or(b'0'));
    out.push(HEX.get(usize::from(c & 0xf)).copied().unwrap_or(b'0'));
}

/// Fixed-capacity stack buffer for zero-alloc formatting of scalars.
struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    #[inline]
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf.get_mut(..self.len).unwrap_or_default()
    }

    #[inline]
    fn push(&mut self, b: u8) {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = b;
            self.len += 1;
        }
    }

    #[inline]
    fn extend_from_slice(&mut self, s: &[u8]) {
        let Some(end) = self.len.checked_add(s.len()) else {
            return;
        };
        if let Some(dst) = self.buf.get_mut(self.len..end) {
            dst.copy_from_slice(s);
            self.len = end;
        }
    }

    #[inline]
    fn push_repeat(&mut self, count: usize, b: u8) {
        let Some(end) = self.len.checked_add(count) else {
            return;
        };
        if let Some(dst) = self.buf.get_mut(self.len..end) {
            dst.fill(b);
            self.len = end;
        }
    }
}

impl<const N: usize> std::io::Write for StackBuf<N> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Exact byte length of `ch` when escaped by Go's HTML-safe `write_str`.
#[inline]
fn canonical_char_len(ch: char) -> usize {
    match ch {
        '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
        '\u{0}'..='\u{1f}' | '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => 6,
        _ => ch.len_utf8(),
    }
}

/// Appends one decoded `char` escaped like Go's HTML-safe `write_str`.
#[inline]
fn push_canonical_char(ch: char, out: &mut Vec<u8>) {
    match ch {
        '"' => out.extend_from_slice(b"\\\""),
        '\\' => out.extend_from_slice(b"\\\\"),
        '\u{8}' => out.extend_from_slice(b"\\b"),
        '\u{c}' => out.extend_from_slice(b"\\f"),
        '\n' => out.extend_from_slice(b"\\n"),
        '\r' => out.extend_from_slice(b"\\r"),
        '\t' => out.extend_from_slice(b"\\t"),
        '\u{0}'..='\u{1f}' | '<' | '>' | '&' => {
            push_u00(out, u8::try_from(u32::from(ch)).unwrap_or(0));
        }
        '\u{2028}' => out.extend_from_slice(b"\\u2028"),
        '\u{2029}' => out.extend_from_slice(b"\\u2029"),
        _ => {
            let mut enc = [0_u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut enc).as_bytes());
        }
    }
}

/// Decodes one `\uXXXX` escape (and optional low surrogate pair) at `b[*i..]`,
/// advancing `*i` past the consumed hex digits.
fn decode_u_escape(b: &[u8], i: &mut usize) -> Result<char, Error> {
    let r = hex4(b, *i).ok_or_else(|| syntax("invalid \\u escape"))?;
    *i += 4;
    let ch = if (0xd800..0xe000).contains(&r) {
        let pair = (r < 0xdc00)
            .then(|| {
                (b.get(*i..*i + 2) == Some(b"\\u"))
                    .then(|| hex4(b, *i + 2))
                    .flatten()
            })
            .flatten()
            .filter(|lo| (0xdc00..0xe000).contains(lo));
        if let Some(lo) = pair {
            *i += 6;
            char::from_u32(0x10000 + ((r - 0xd800) << 10) + (lo - 0xdc00)).unwrap_or('\u{fffd}')
        } else {
            '\u{fffd}'
        }
    } else {
        char::from_u32(r).unwrap_or('\u{fffd}')
    };
    Ok(ch)
}

/// Decodes one non-ASCII byte run at `b[*i..]`, advancing `*i` by one UTF-8
/// scalar value (or one invalid byte mapped to `U+FFFD`, matching Go).
fn decode_non_ascii(b: &[u8], i: &mut usize) -> char {
    let chunk = b.get(*i..(*i + 4).min(b.len())).unwrap_or_default();
    let valid = match std::str::from_utf8(chunk) {
        Ok(s) => s,
        Err(e) => std::str::from_utf8(chunk.get(..e.valid_up_to()).unwrap_or_default())
            .unwrap_or_default(),
    };
    if let Some(ch) = valid.chars().next() {
        *i += ch.len_utf8();
        ch
    } else {
        *i += 1;
        '\u{fffd}'
    }
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[inline]
fn fnv_bytes(h: &mut u64, bs: &[u8]) {
    for &b in bs {
        *h ^= u64::from(b);
        *h = h.wrapping_mul(FNV_PRIME);
    }
}

#[inline]
fn fnv_char(h: &mut u64, ch: char) {
    let mut enc = [0_u8; 4];
    fnv_bytes(h, ch.encode_utf8(&mut enc).as_bytes());
}

/// Returns `(end_index, canonical_byte_len, decoded_utf8_fnv1a)` for the JSON
/// string token starting at `b[start] == b'"'`, performing zero heap
/// allocations. Matches [`decode_str`] followed by [`write_str`] byte for byte,
/// and hashes the decoded UTF-8 bytes so equivalent escapes (`"\u0061"` and
/// `"a"`) yield the same hash.
fn canonical_str_len_and_hash(b: &[u8], start: usize) -> Result<(usize, usize, u64), Error> {
    if b.get(start) != Some(&b'"') {
        return Err(syntax("expected a JSON string"));
    }
    let mut i = start + 1;
    let mut len = 2_usize; // opening and closing '"'
    let mut hash = FNV_OFFSET;
    loop {
        let rest = b.get(i..).unwrap_or_default();
        let n = rest
            .iter()
            .position(|&c| {
                c == b'"'
                    || c == b'\\'
                    || c == b'<'
                    || c == b'>'
                    || c == b'&'
                    || !(0x20..0x80).contains(&c)
            })
            .ok_or_else(|| syntax("unterminated JSON string"))?;
        fnv_bytes(&mut hash, rest.get(..n).unwrap_or_default());
        len = len
            .checked_add(n)
            .ok_or_else(|| syntax("value too large to re-encode"))?;
        i += n;
        let Some(&c) = b.get(i) else {
            return Err(syntax("unterminated JSON string"));
        };
        match c {
            b'"' => return Ok((i + 1, len, hash)),
            b'<' | b'>' | b'&' => {
                fnv_bytes(&mut hash, &[c]);
                len = len
                    .checked_add(6)
                    .ok_or_else(|| syntax("value too large to re-encode"))?;
                i += 1;
            }
            b'\\' => {
                let e = b.get(i + 1).copied().unwrap_or(0);
                i += 2;
                let (ch, add) = match e {
                    b'"' => ('"', 2),
                    b'\\' => ('\\', 2),
                    b'/' => ('/', 1),
                    b'b' => ('\u{8}', 2),
                    b'f' => ('\u{c}', 2),
                    b'n' => ('\n', 2),
                    b'r' => ('\r', 2),
                    b't' => ('\t', 2),
                    b'u' => {
                        let ch = decode_u_escape(b, &mut i)?;
                        (ch, canonical_char_len(ch))
                    }
                    _ => return Err(syntax("invalid escape in JSON string")),
                };
                fnv_char(&mut hash, ch);
                len = len
                    .checked_add(add)
                    .ok_or_else(|| syntax("value too large to re-encode"))?;
            }
            0x00..=0x1f => return Err(syntax("control character in JSON string")),
            _ => {
                let ch = decode_non_ascii(b, &mut i);
                fnv_char(&mut hash, ch);
                len = len
                    .checked_add(canonical_char_len(ch))
                    .ok_or_else(|| syntax("value too large to re-encode"))?;
            }
        }
    }
}

/// Returns `(end_index, canonical_byte_len)` for the JSON string token starting
/// at `b[start] == b'"'`, performing zero heap allocations. Matches
/// [`decode_str`] followed by [`write_str`] byte for byte.
fn canonical_str_len(b: &[u8], start: usize) -> Result<(usize, usize), Error> {
    let (end, len, _) = canonical_str_len_and_hash(b, start)?;
    Ok((end, len))
}

/// Streams the JSON string token starting at `b[start] == b'"'` directly into
/// `out` in Go's canonical HTML-safe form without allocating a temporary
/// `String`; returns the index just past the closing quote.
fn write_canonical_str(b: &[u8], start: usize, out: &mut Vec<u8>) -> Result<usize, Error> {
    if b.get(start) != Some(&b'"') {
        return Err(syntax("expected a JSON string"));
    }
    let saved_len = out.len();
    out.push(b'"');
    let mut i = start + 1;
    loop {
        let rest = b.get(i..).unwrap_or_default();
        let Some(n) = rest.iter().position(|&c| {
            c == b'"'
                || c == b'\\'
                || c == b'<'
                || c == b'>'
                || c == b'&'
                || !(0x20..0x80).contains(&c)
        }) else {
            out.truncate(saved_len);
            return Err(syntax("unterminated JSON string"));
        };
        out.extend_from_slice(rest.get(..n).unwrap_or_default());
        i += n;
        let Some(&c) = b.get(i) else {
            out.truncate(saved_len);
            return Err(syntax("unterminated JSON string"));
        };
        match c {
            b'"' => {
                out.push(b'"');
                return Ok(i + 1);
            }
            b'<' | b'>' | b'&' => {
                push_u00(out, c);
                i += 1;
            }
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
                    b'u' => match decode_u_escape(b, &mut i) {
                        Ok(ch) => ch,
                        Err(err) => {
                            out.truncate(saved_len);
                            return Err(err);
                        }
                    },
                    _ => {
                        out.truncate(saved_len);
                        return Err(syntax("invalid escape in JSON string"));
                    }
                };
                push_canonical_char(ch, out);
            }
            0x00..=0x1f => {
                out.truncate(saved_len);
                return Err(syntax("control character in JSON string"));
            }
            _ => {
                let ch = decode_non_ascii(b, &mut i);
                push_canonical_char(ch, out);
            }
        }
    }
}

/// Bounded variant of [`write_canonical_str`]: appends the canonical HTML-safe
/// JSON string starting at `b[start] == b'"'` into `out` ONLY if the total
/// buffer length stays `<= out_limit`. Returns `Ok(Some(end_i))` on success,
/// or `Ok(None)` (leaving `out` truncated back to its original length without
/// ever exceeding `out_limit` or reallocating) if the encoded string would
/// exceed `out_limit`.
fn try_write_canonical_str(
    b: &[u8],
    start: usize,
    out: &mut Vec<u8>,
    out_limit: usize,
) -> Result<Option<usize>, Error> {
    if b.get(start) != Some(&b'"') {
        return Err(syntax("expected a JSON string"));
    }
    let saved_len = out.len();
    if saved_len >= out_limit {
        return Ok(None);
    }
    out.push(b'"');
    let mut i = start + 1;
    loop {
        let rest = b.get(i..).unwrap_or_default();
        let Some(n) = rest.iter().position(|&c| {
            c == b'"'
                || c == b'\\'
                || c == b'<'
                || c == b'>'
                || c == b'&'
                || !(0x20..0x80).contains(&c)
        }) else {
            out.truncate(saved_len);
            return Err(syntax("unterminated JSON string"));
        };
        if out.len().saturating_add(n) > out_limit {
            out.truncate(saved_len);
            return Ok(None);
        }
        out.extend_from_slice(rest.get(..n).unwrap_or_default());
        i += n;
        let Some(&c) = b.get(i) else {
            out.truncate(saved_len);
            return Err(syntax("unterminated JSON string"));
        };
        match c {
            b'"' => {
                if out.len() >= out_limit {
                    out.truncate(saved_len);
                    return Ok(None);
                }
                out.push(b'"');
                return Ok(Some(i + 1));
            }
            b'<' | b'>' | b'&' => {
                if out.len().saturating_add(6) > out_limit {
                    out.truncate(saved_len);
                    return Ok(None);
                }
                push_u00(out, c);
                i += 1;
            }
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
                    b'u' => match decode_u_escape(b, &mut i) {
                        Ok(ch) => ch,
                        Err(err) => {
                            out.truncate(saved_len);
                            return Err(err);
                        }
                    },
                    _ => {
                        out.truncate(saved_len);
                        return Err(syntax("invalid escape in JSON string"));
                    }
                };
                if out.len().saturating_add(canonical_char_len(ch)) > out_limit {
                    out.truncate(saved_len);
                    return Ok(None);
                }
                push_canonical_char(ch, out);
            }
            0x00..=0x1f => {
                out.truncate(saved_len);
                return Err(syntax("control character in JSON string"));
            }
            _ => {
                let ch = decode_non_ascii(b, &mut i);
                if out.len().saturating_add(canonical_char_len(ch)) > out_limit {
                    out.truncate(saved_len);
                    return Ok(None);
                }
                push_canonical_char(ch, out);
            }
        }
    }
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
///
/// `s` is valid UTF-8, so the only non-ASCII code points that need escaping
/// are U+2028 / U+2029; no per-sequence revalidation is needed.
pub(crate) fn write_str(s: &str, out: &mut Vec<u8>) {
    out.reserve(s.len() + 2);
    out.push(b'"');
    escape_utf8_body(s.as_bytes(), out);
    out.push(b'"');
}

/// Appends the Go `string` holding raw bytes `b` as a JSON string, exactly like
/// Go's HTML-safe `encoding/json` (`encodeState.string`): every byte of an
/// invalid UTF-8 sequence becomes the six characters `\ufffd`, `<`, `>`, `&`,
/// U+2028 and U+2029 are `\u`-escaped, and control bytes use the short
/// escapes or `\u00XX`.
///
/// Fast path: an all-ASCII string with nothing to escape (the common
/// case: names, labels, keys) is copied with one `memcpy`; anything else takes
/// [`write_bytes_str_escaping`]. Both produce identical bytes.
pub(crate) fn write_bytes_str(b: &[u8], out: &mut Vec<u8>) {
    if b.iter().all(|&c| json_ascii_verbatim(c)) {
        out.reserve(b.len() + 2);
        out.push(b'"');
        out.extend_from_slice(b);
        out.push(b'"');
        return;
    }
    write_bytes_str_escaping(b, out);
}

/// `true` for an ASCII byte Go's HTML-safe `encoding/json` emits verbatim
/// inside a string (`0x20..=0x7f`, except `"`, `\`, `<`, `>`, `&`).
#[inline]
const fn json_ascii_verbatim(c: u8) -> bool {
    matches!(c, 0x20..=0x7f) && !matches!(c, b'"' | b'\\' | b'<' | b'>' | b'&')
}

/// The general (escaping) path of [`write_bytes_str`].
fn write_bytes_str_escaping(b: &[u8], out: &mut Vec<u8>) {
    out.reserve(b.len() + 2);
    out.push(b'"');
    let mut rest = b;
    loop {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                escape_utf8_body(s.as_bytes(), out);
                break;
            }
            Err(e) => {
                // `rest[..valid_up_to]` is valid UTF-8; the byte after it does not
                // start a valid sequence, and Go (`utf8.DecodeRuneInString`
                // returning `RuneError, 1`) replaces it alone and resumes at the
                // next byte.
                let valid = e.valid_up_to();
                escape_utf8_body(rest.get(..valid).unwrap_or_default(), out);
                out.extend_from_slice(b"\\ufffd");
                rest = rest.get(valid + 1..).unwrap_or_default();
            }
        }
    }
    out.push(b'"');
}

/// Bytes that end a verbatim run in valid UTF-8: C0 controls, `"`, `\\`, the
/// HTML-unsafe `<` `>` `&`, and `0xE2` (lead byte of U+2028 / U+2029).
#[inline]
const fn ends_verbatim_run(c: u8) -> bool {
    matches!(c, 0x00..=0x1f | b'"' | b'\\' | b'<' | b'>' | b'&' | 0xe2)
}

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;

/// High bit set in some lane iff some byte of `w` equals `v` (exact "any" test).
#[inline]
fn swar_has_byte(w: u64, v: u8) -> u64 {
    let x = w ^ (SWAR_LO * u64::from(v));
    x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}

/// `false` only when no byte of the 8-byte little-endian word `w` can end a
/// verbatim run: every byte is in `0x20..=0x7f` and none is `"` `\\` `<` `>`
/// `&`. Bytes `>= 0x80` conservatively report `true` (the per-byte scan then
/// decides).
#[inline]
fn swar_may_end_run(w: u64) -> bool {
    // A lane `< 0x20` borrows into its own high bit (the lowest such lane sees
    // no incoming borrow when all lower lanes are `0x20..=0x7f`); `| w` catches
    // lanes `>= 0x80`.
    let ctl_or_high = (w.wrapping_sub(SWAR_LO * 0x20) | w) & SWAR_HI;
    (ctl_or_high
        | swar_has_byte(w, b'"')
        | swar_has_byte(w, b'\\')
        | swar_has_byte(w, b'<')
        | swar_has_byte(w, b'>')
        | swar_has_byte(w, b'&'))
        != 0
}

/// Index of the first byte at or after `from` for which [`ends_verbatim_run`]
/// holds, or `b.len()`. Skips clean 8-byte chunks with one SWAR test.
#[inline]
fn next_run_end(b: &[u8], from: usize) -> usize {
    let rest = b.get(from..).unwrap_or_default();
    let mut chunks = rest.chunks_exact(8);
    let mut at = from;
    for chunk in &mut chunks {
        let clean =
            <[u8; 8]>::try_from(chunk).is_ok_and(|w| !swar_may_end_run(u64::from_le_bytes(w)));
        if !clean {
            if let Some(p) = chunk.iter().position(|&c| ends_verbatim_run(c)) {
                return at + p;
            }
        }
        at += 8;
    }
    let tail = chunks.remainder();
    at + tail
        .iter()
        .position(|&c| ends_verbatim_run(c))
        .unwrap_or(tail.len())
}

/// Escapes the valid UTF-8 `b` (no surrounding quotes) per Go's HTML-safe
/// `encoding/json`, bulk-copying verbatim runs.
fn escape_utf8_body(b: &[u8], out: &mut Vec<u8>) {
    let mut start = 0;
    let mut i = 0;
    loop {
        i = next_run_end(b, i);
        let Some(&c) = b.get(i) else { break };
        let (rep, adv): (&[u8], usize) = match c {
            b'"' => (b"\\\"", 1),
            b'\\' => (b"\\\\", 1),
            0x08 => (b"\\b", 1),
            0x0c => (b"\\f", 1),
            b'\n' => (b"\\n", 1),
            b'\r' => (b"\\r", 1),
            b'\t' => (b"\\t", 1),
            0xe2 => match b.get(i + 1..i + 3) {
                Some([0x80, 0xa8]) => (b"\\u2028", 3),
                Some([0x80, 0xa9]) => (b"\\u2029", 3),
                // Any other U+2000..U+2FFF code point is copied verbatim.
                _ => {
                    i += 1;
                    continue;
                }
            },
            // Remaining run-ending bytes: other C0 controls, `<`, `>`, `&`.
            _ => (b"", 1),
        };
        out.extend_from_slice(b.get(start..i).unwrap_or_default());
        if rep.is_empty() {
            push_u00(out, c);
        } else {
            out.extend_from_slice(rep);
        }
        i += adv;
        start = i;
    }
    out.extend_from_slice(b.get(start..).unwrap_or_default());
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

/// Fixed-size bitset stack for JSON container nesting (`1` = `{`, `0` = `[`).
/// Holds up to [`MAX_DEPTH`] (10 000) nesting levels in ~1.25 KiB on the stack,
/// so [`valid`] and [`compact`] perform zero heap allocations.
const VALID_STACK_WORDS: usize = MAX_DEPTH.div_ceil(64);

struct DepthBitStack {
    words: [u64; VALID_STACK_WORDS],
    len: usize,
}

impl DepthBitStack {
    #[inline]
    fn new() -> Self {
        Self {
            words: [0; VALID_STACK_WORDS],
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, is_obj: bool) -> bool {
        if self.len >= MAX_DEPTH {
            return false;
        }
        let bit = 1_u64 << (self.len % 64);
        if let Some(w) = self.words.get_mut(self.len / 64) {
            if is_obj {
                *w |= bit;
            } else {
                *w &= !bit;
            }
        }
        self.len += 1;
        true
    }

    #[inline]
    fn last_is_obj(&self) -> Option<bool> {
        let top = self.len.checked_sub(1)?;
        let w = *self.words.get(top / 64)?;
        Some((w & (1_u64 << (top % 64))) != 0)
    }

    #[inline]
    fn pop(&mut self) {
        self.len = self.len.saturating_sub(1);
    }
}

/// Top-level JSON value category returned by [`validate_any`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonTopKind {
    /// JSON `null`.
    Null,
    /// JSON object (`{...}`).
    Object,
    /// JSON array, string, number or boolean.
    Other,
}

/// Go `encoding/json` `quoteChar` (`encoding/json/scanner.go`).
#[cold]
#[inline(never)]
fn quote_char(b: u8) -> String {
    match b {
        b'\'' => "'\\''".to_owned(),
        b'"' => "'\"'".to_owned(),
        0x20..=0x7e => format!("'{}'", char::from(b)),
        0x07 => "'\\a'".to_owned(),
        0x08 => "'\\b'".to_owned(),
        0x0c => "'\\f'".to_owned(),
        b'\n' => "'\\n'".to_owned(),
        b'\r' => "'\\r'".to_owned(),
        b'\t' => "'\\t'".to_owned(),
        0x0b => "'\\v'".to_owned(),
        other => format!("'\\x{other:02x}'"),
    }
}

#[cold]
#[inline(never)]
fn syntax_at(raw: &[u8], pos: usize, ctx: &str) -> String {
    match raw.get(pos) {
        None => "unexpected end of JSON input".to_owned(),
        Some(&b) => format!("invalid character {} {ctx}", quote_char(b)),
    }
}

/// Scans a JSON string starting at `b[start] == b'"'`, returning either the
/// index past the closing `"` or a Go `encoding/json` syntax error message.
fn scan_string_err(b: &[u8], start: usize) -> Result<usize, String> {
    let mut i = start + 1;
    loop {
        match b.get(i).copied() {
            None => return Err("unexpected end of JSON input".to_owned()),
            Some(b'"') => return Ok(i + 1),
            Some(b'\\') => match b.get(i + 1).copied() {
                None => return Err("unexpected end of JSON input".to_owned()),
                Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => i += 2,
                Some(b'u') => {
                    for off in 0..4 {
                        let Some(&d) = b.get(i + 2 + off) else {
                            return Err("unexpected end of JSON input".to_owned());
                        };
                        if !d.is_ascii_hexdigit() {
                            return Err(format!(
                                "invalid character {} in \\u hexadecimal character escape",
                                quote_char(d)
                            ));
                        }
                    }
                    i += 6;
                }
                Some(c) => {
                    return Err(format!(
                        "invalid character {} in string escape code",
                        quote_char(c)
                    ));
                }
            },
            Some(c @ 0x00..=0x1f) => {
                return Err(format!(
                    "invalid character {} in string literal",
                    quote_char(c)
                ));
            }
            Some(_) => i += 1,
        }
    }
}

/// Scans a JSON literal (`true`, `false`, `null`) starting at `b[i]`.
fn scan_literal_err(b: &[u8], i: usize) -> Result<usize, String> {
    let (lit, name): (&[u8], &str) = match b.get(i).copied() {
        Some(b't') => (b"true", "true"),
        Some(b'f') => (b"false", "false"),
        Some(b'n') => (b"null", "null"),
        _ => return Err(syntax_at(b, i, "looking for beginning of value")),
    };
    for (off, &want) in lit.iter().enumerate() {
        match b.get(i + off).copied() {
            None => return Err("unexpected end of JSON input".to_owned()),
            Some(got) if got == want => {}
            Some(got) => {
                return Err(format!(
                    "invalid character {} in literal {name} (expecting {})",
                    quote_char(got),
                    quote_char(want)
                ));
            }
        }
    }
    Ok(i + lit.len())
}

/// Scans a JSON number starting at `b[start]` with Go `encoding/json` error
/// text on malformed numbers.
fn scan_number_err(b: &[u8], start: usize) -> Result<usize, String> {
    let mut i = start;
    if b.get(i) == Some(&b'-') {
        i += 1;
        if b.get(i).is_none() {
            return Err("unexpected end of JSON input".to_owned());
        }
    }
    match b.get(i).copied() {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            while b.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        Some(c) if i == start => {
            return Err(format!(
                "invalid character {} looking for beginning of value",
                quote_char(c)
            ));
        }
        Some(c) => {
            return Err(format!(
                "invalid character {} in numeric literal",
                quote_char(c)
            ));
        }
        None => return Err("unexpected end of JSON input".to_owned()),
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        match b.get(i).copied() {
            Some(b'0'..=b'9') => {
                while b.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
            }
            Some(c) => {
                return Err(format!(
                    "invalid character {} after decimal point in numeric literal",
                    quote_char(c)
                ));
            }
            None => return Err("unexpected end of JSON input".to_owned()),
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        match b.get(i).copied() {
            Some(b'0'..=b'9') => {
                while b.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
            }
            Some(c) => {
                return Err(format!(
                    "invalid character {} in exponent of numeric literal",
                    quote_char(c)
                ));
            }
            None => return Err("unexpected end of JSON input".to_owned()),
        }
    }
    Ok(i)
}

/// Scans `string ':'` at `b[i]` (whitespace already skipped), returning the
/// index of the member value (whitespace skipped).
fn scan_key_err(b: &[u8], i: usize) -> Result<usize, String> {
    if b.get(i) != Some(&b'"') {
        return Err(syntax_at(
            b,
            i,
            "looking for beginning of object key string",
        ));
    }
    let after_key = skip_ws(b, scan_string_err(b, i)?);
    if b.get(after_key) != Some(&b':') {
        return Err(syntax_at(b, after_key, "after object key"));
    }
    Ok(skip_ws(b, after_key + 1))
}

/// Validates `raw` like Go's `var v any; json.Unmarshal(raw, &v)`
/// (`encoding/json/decode.go:838-847` + `checkValid`): checks full RFC 8259
/// syntax, `MAX_DEPTH` nesting, and that every JSON number fits in finite
/// `float64` (e.g., `1e400` fails with `json: cannot unmarshal number 1e400
/// into Go value of type float64`). Syntax errors take precedence over
/// number-range errors, matching Go's two-phase `checkValid` + `decodeState`.
/// Zero heap allocations on valid input.
pub(crate) fn validate_any(raw: &[u8]) -> Result<JsonTopKind, String> {
    let mut stack = DepthBitStack::new();
    let mut i = skip_ws(raw, 0);
    let top = match raw.get(i) {
        None => return Err("unexpected end of JSON input".to_owned()),
        Some(b'{') => JsonTopKind::Object,
        Some(b'n') => JsonTopKind::Null,
        Some(_) => JsonTopKind::Other,
    };
    // Go runs `checkValid` before `convertNumber`; keep the first overflowing
    // number slice and report it only if the full syntax check passes.
    let mut first_overflow: Option<&str> = None;
    'value: loop {
        let Some(&c) = raw.get(i) else {
            return Err("unexpected end of JSON input".to_owned());
        };
        match c {
            b'{' | b'[' => {
                if stack.len >= MAX_DEPTH {
                    return Err("exceeded max depth".to_owned());
                }
                let is_obj = c == b'{';
                let close = if is_obj { b'}' } else { b']' };
                i = skip_ws(raw, i + 1);
                if raw.get(i) == Some(&close) {
                    i += 1;
                } else {
                    if !stack.push(is_obj) {
                        return Err("exceeded max depth".to_owned());
                    }
                    if is_obj {
                        i = scan_key_err(raw, i)?;
                    }
                    continue 'value;
                }
            }
            b'"' => i = scan_string_err(raw, i)?,
            b't' | b'f' | b'n' => i = scan_literal_err(raw, i)?,
            _ => {
                let end = scan_number_err(raw, i)?;
                if first_overflow.is_none() {
                    if let Some(num) = raw.get(i..end).and_then(|s| core::str::from_utf8(s).ok()) {
                        if !num.parse::<f64>().is_ok_and(f64::is_finite) {
                            first_overflow = Some(num);
                        }
                    }
                }
                i = end;
            }
        }
        loop {
            i = skip_ws(raw, i);
            let Some(is_obj) = stack.last_is_obj() else {
                if i != raw.len() {
                    return Err(syntax_at(raw, i, "after top-level value"));
                }
                if let Some(num) = first_overflow {
                    return Err(format!(
                        "json: cannot unmarshal number {num} into Go value of type float64"
                    ));
                }
                return Ok(top);
            };
            match (raw.get(i), is_obj) {
                (Some(b','), false) => {
                    i = skip_ws(raw, i + 1);
                    continue 'value;
                }
                (Some(b','), true) => {
                    i = scan_key_err(raw, skip_ws(raw, i + 1))?;
                    continue 'value;
                }
                (Some(b']'), false) | (Some(b'}'), true) => {
                    stack.pop();
                    i += 1;
                }
                (_, true) => return Err(syntax_at(raw, i, "after object key:value pair")),
                (_, false) => return Err(syntax_at(raw, i, "after array element")),
            }
        }
    }
}

/// True when `raw` is exactly one valid JSON value (surrounding whitespace
/// allowed), like Go's `json.Valid`. Zero heap allocations.
pub(crate) fn valid(raw: &[u8]) -> bool {
    let mut stack = DepthBitStack::new();
    let mut i = skip_ws(raw, 0);
    'value: loop {
        let Some(&c) = raw.get(i) else {
            return false;
        };
        match c {
            b'{' | b'[' => {
                if stack.len >= MAX_DEPTH {
                    return false;
                }
                let is_obj = c == b'{';
                let close = if is_obj { b'}' } else { b']' };
                i = skip_ws(raw, i + 1);
                if raw.get(i) == Some(&close) {
                    i += 1;
                } else {
                    if !stack.push(is_obj) {
                        return false;
                    }
                    if is_obj {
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
            let Some(is_obj) = stack.last_is_obj() else {
                return i == raw.len();
            };
            match (raw.get(i), is_obj) {
                (Some(b','), false) => {
                    i = skip_ws(raw, i + 1);
                    continue 'value;
                }
                (Some(b','), true) => {
                    let Some(n) = scan_key(raw, skip_ws(raw, i + 1)) else {
                        return false;
                    };
                    i = n;
                    continue 'value;
                }
                (Some(b']'), false) | (Some(b'}'), true) => {
                    stack.pop();
                    i += 1;
                }
                _ => return false,
            }
        }
    }
}

/// Exact byte length of [`compact`] output for already-validated JSON `raw`
/// (zero heap allocations).
fn compact_len_unchecked(raw: &[u8]) -> usize {
    let (mut in_str, mut esc) = (false, false);
    let mut len = 0_usize;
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
            b'<' | b'>' | b'&' => len += 6,
            0xe2 if raw.get(k + 1) == Some(&0x80)
                && matches!(raw.get(k + 2), Some(0xa8 | 0xa9)) =>
            {
                len += 6;
                k += 3;
                continue;
            }
            _ => len += 1,
        }
        k += 1;
    }
    len
}

/// Go `json.Compact` with HTML escaping (what `json.Marshal` does to the bytes
/// a `MarshalJSON` method returns): validates `raw`, drops insignificant
/// whitespace, escapes `<`, `>`, `&`, U+2028 and U+2029, and copies every
/// other byte verbatim.
pub(crate) fn compact(raw: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if !valid(raw) {
        return Err(syntax("invalid JSON in raw value"));
    }
    out.reserve(compact_len_unchecked(raw));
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

/// Formats `f` into a stack buffer the way Go's `encoding/json` float64
/// encoder does, avoiding heap allocations on the normal path.
fn format_go_float(f: f64) -> StackBuf<48> {
    let mut sci = StackBuf::<32>::new();
    // `io::Write` on `StackBuf` is infallible.
    drop(write!(sci, "{f:e}"));
    let sci_slice = sci.as_slice();
    let (neg, body) = match sci_slice.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, sci_slice),
    };
    let at = body.iter().position(|&c| c == b'e').unwrap_or(body.len());
    let mut digits = StackBuf::<24>::new();
    for &c in body.get(..at).unwrap_or_default() {
        if c.is_ascii_digit() {
            digits.push(c);
        }
    }
    let exp: i32 = std::str::from_utf8(body.get(at + 1..).unwrap_or_default())
        .ok()
        .and_then(|e| e.parse().ok())
        .unwrap_or(0);
    round_tie_to_even(f, digits.as_mut_slice(), exp);
    let digits = digits.as_slice();
    let mut out = StackBuf::<48>::new();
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
            // `io::Write` on `StackBuf` is infallible.
            drop(write!(out, "-{}", exp.unsigned_abs()));
        } else {
            // `io::Write` on `StackBuf` is infallible.
            drop(write!(out, "+{exp:02}"));
        }
    } else if exp < 0 {
        out.extend_from_slice(b"0.");
        let zeros = usize::try_from(exp.unsigned_abs().saturating_sub(1)).unwrap_or(0);
        out.push_repeat(zeros, b'0');
        out.extend_from_slice(digits);
    } else {
        let int_len = usize::try_from(exp).unwrap_or(0) + 1;
        let (int, frac) = digits.split_at(int_len.min(digits.len()));
        out.extend_from_slice(int);
        out.push_repeat(int_len - int.len(), b'0');
        if !frac.is_empty() {
            out.push(b'.');
            out.extend_from_slice(frac);
        }
    }
    out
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
    let buf = format_go_float(f);
    out.extend_from_slice(buf.as_slice());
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
        let mut cand = StackBuf::<24>::new();
        cand.extend_from_slice(digits);
        if let Some(l) = cand.as_mut_slice().last_mut() {
            *l = alt;
        }
        let mut text = StackBuf::<48>::new();
        text.extend_from_slice(cand.as_slice());
        // `io::Write` on `StackBuf` is infallible.
        drop(write!(text, "e{point}"));
        let parsed = std::str::from_utf8(text.as_slice())
            .ok()
            .and_then(|s| s.parse::<f64>().ok());
        if parsed != Some(f.abs()) {
            continue;
        }
        // Exact decimal expansion of |f| (a binary64 never needs more than
        // 767 significant digits): a tie is the lower candidate followed by a
        // single `5` and nothing else.
        let mut exact = StackBuf::<820>::new();
        drop(write!(exact, "{:.800e}", f.abs()));
        let mut mantissa = StackBuf::<810>::new();
        for &b in exact.as_slice() {
            if b == b'e' {
                break;
            }
            if b.is_ascii_digit() {
                mantissa.push(b);
            }
        }
        let m = mantissa.as_slice();
        let n = digits.len();
        let tie = {
            let low: &[u8] = if alt < last { cand.as_slice() } else { digits };
            m.get(..n) == Some(low)
                && m.get(n) == Some(&b'5')
                && m.get(n + 1..).is_some_and(|t| t.iter().all(|&c| c == b'0'))
        };
        if tie {
            digits.copy_from_slice(cand.as_slice());
            return;
        }
    }
}

/// Formats one JSON number token into a stack buffer like `sigs.k8s.io/json`
/// decoding into `interface{}` with `PreserveInts`, then `json.Marshal`.
fn canonical_number_buf(tok: &[u8]) -> Result<StackBuf<48>, Error> {
    let Ok(text) = std::str::from_utf8(tok) else {
        return Err(syntax("invalid number"));
    };
    if tok.iter().all(|&c| c == b'-' || c.is_ascii_digit()) {
        if let Ok(v) = text.parse::<i64>() {
            let mut buf = StackBuf::<48>::new();
            // `io::Write` on `StackBuf` is infallible.
            drop(write!(buf, "{v}"));
            return Ok(buf);
        }
    }
    let Ok(f) = text.parse::<f64>() else {
        return Err(syntax("invalid number"));
    };
    if !f.is_finite() {
        return Err(syntax("number out of range for float64"));
    }
    Ok(format_go_float(f))
}

/// Exact canonical byte length of one JSON number token (zero heap allocations
/// on the normal path).
fn canonical_number_len(tok: &[u8]) -> Result<usize, Error> {
    Ok(canonical_number_buf(tok)?.len)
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

/// Reads the object key at `b[i]` (whitespace skipped) and the `:` after it,
/// returning `(value_index, canonical_key_len, decoded_key_hash)` without
/// allocating.
fn canonical_key_len_and_hash(b: &[u8], i: usize) -> Result<(usize, usize, u64), Error> {
    let (end, klen, hash) = canonical_str_len_and_hash(b, i)?;
    let i = skip_ws(b, end);
    if b.get(i) != Some(&b':') {
        return Err(syntax("expected ':' after object key"));
    }
    Ok((skip_ws(b, i + 1), klen, hash))
}

/// Returns the next decoded Unicode scalar value from a validated JSON string
/// token (`b[*i..]` starting after the opening `"`), or `None` at the closing
/// `"`. Matches [`decode_str`] scalar for scalar with zero heap allocations.
#[inline]
fn next_decoded_char(b: &[u8], i: &mut usize) -> Option<char> {
    let c = *b.get(*i)?;
    match c {
        b'"' => None,
        b'\\' => {
            let e = b.get(*i + 1).copied().unwrap_or(0);
            *i += 2;
            let ch = match e {
                b'"' => '"',
                b'\\' => '\\',
                b'/' => '/',
                b'b' => '\u{8}',
                b'f' => '\u{c}',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => decode_u_escape(b, i).unwrap_or('\u{fffd}'),
                _ => return None,
            };
            Some(ch)
        }
        0x20..=0x7f => {
            *i += 1;
            Some(char::from(c))
        }
        _ => Some(decode_non_ascii(b, i)),
    }
}

/// Compares the decoded UTF-8 text of two validated JSON string tokens starting
/// at `raw[a_start] == b'"'` and `raw[b_start] == b'"'` with zero heap
/// allocations.
fn cmp_decoded_json_str(raw: &[u8], a_start: usize, b_start: usize) -> Ordering {
    if a_start == b_start {
        return Ordering::Equal;
    }
    let mut ia = a_start + 1;
    let mut ib = b_start + 1;
    loop {
        if let (Some(ba), Some(bb)) = (raw.get(ia).copied(), raw.get(ib).copied()) {
            let plain_a = ba != b'"' && ba != b'\\' && (0x20..0x80).contains(&ba);
            let plain_b = bb != b'"' && bb != b'\\' && (0x20..0x80).contains(&bb);
            if plain_a && plain_b {
                if ba != bb {
                    return ba.cmp(&bb);
                }
                ia += 1;
                ib += 1;
                continue;
            }
        }
        match (
            next_decoded_char(raw, &mut ia),
            next_decoded_char(raw, &mut ib),
        ) {
            (Some(x), Some(y)) if x == y => {}
            (Some(x), Some(y)) => return x.cmp(&y),
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
        }
    }
}

/// Stack-first resizable buffer for `Copy` items: holds up to `N` elements
/// inline with zero heap allocations and spills to a fallible `Vec` only when
/// needed.
enum SmallBuf<T: Copy, const N: usize> {
    Inline { len: usize, buf: [T; N] },
    Heap(Vec<T>),
}

impl<T: Copy, const N: usize> SmallBuf<T, N> {
    #[inline]
    fn new(zero: T) -> Self {
        Self::Inline {
            len: 0,
            buf: [zero; N],
        }
    }

    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Inline { len, .. } => *len,
            Self::Heap(v) => v.len(),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[T] {
        match self {
            Self::Inline { len, buf } => buf.get(..*len).unwrap_or_default(),
            Self::Heap(v) => v.as_slice(),
        }
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [T] {
        match self {
            Self::Inline { len, buf } => buf.get_mut(..*len).unwrap_or_default(),
            Self::Heap(v) => v.as_mut_slice(),
        }
    }

    #[inline]
    fn last_mut(&mut self) -> Option<&mut T> {
        self.as_mut_slice().last_mut()
    }

    #[inline]
    fn truncate(&mut self, n: usize) {
        match self {
            Self::Inline { len, .. } => {
                if n < *len {
                    *len = n;
                }
            }
            Self::Heap(v) => v.truncate(n),
        }
    }

    #[inline]
    fn pop(&mut self) -> Option<T> {
        match self {
            Self::Inline { len, buf } => {
                let idx = len.checked_sub(1)?;
                *len = idx;
                buf.get(idx).copied()
            }
            Self::Heap(v) => v.pop(),
        }
    }

    fn push(&mut self, item: T) -> Result<(), Error> {
        match self {
            Self::Inline { len, buf } => {
                if let Some(slot) = buf.get_mut(*len) {
                    *slot = item;
                    *len += 1;
                    return Ok(());
                }
                let mut v = Vec::new();
                v.try_reserve_exact(N.saturating_mul(2).max(1))
                    .map_err(|e| oom(&e))?;
                v.extend_from_slice(buf.get(..*len).unwrap_or_default());
                v.push(item);
                *self = Self::Heap(v);
                Ok(())
            }
            Self::Heap(v) => {
                if v.len() == v.capacity() {
                    v.try_reserve(1).map_err(|e| oom(&e))?;
                }
                v.push(item);
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Two-pass zero-`Val` exact-capacity `interface{}` canonicalisation.
// ---------------------------------------------------------------------------

/// Entry mode for [`validate_json_segment`].
#[derive(Clone, Copy)]
enum ValidateMode {
    /// Validate one full JSON value starting at `start_i`.
    Value,
    /// Validate the remainder of `count` nested open arrays after one element
    /// has already been validated (`raw[start_i]` is `,` or `]`).
    AfterArrs { count: usize },
    /// Validate an object member's value starting at `start_i` and the
    /// remainder of its enclosing object up to `}`.
    ObjMemberValue,
}

/// Zero-allocation iterative JSON validator (strict syntax, valid strings,
/// finite `float64` numbers, and `base_depth + local_depth <= MAX_DEPTH`).
fn validate_json_segment(
    raw: &[u8],
    start_i: usize,
    base_depth: usize,
    mode: ValidateMode,
) -> Result<usize, Error> {
    let mut stack = DepthBitStack::new();
    let mut i = start_i;
    let mut skip_first_value = false;
    match mode {
        ValidateMode::Value => {}
        ValidateMode::AfterArrs { count } => {
            for _ in 0..count {
                if !stack.push(false) {
                    return Err(syntax("exceeded max depth"));
                }
            }
            skip_first_value = true;
        }
        ValidateMode::ObjMemberValue => {
            if !stack.push(true) {
                return Err(syntax("exceeded max depth"));
            }
        }
    }

    'value: loop {
        if !skip_first_value {
            let Some(&c) = raw.get(i) else {
                return Err(syntax("unexpected end of JSON input"));
            };
            match c {
                b'{' | b'[' => {
                    if base_depth.saturating_add(stack.len) >= MAX_DEPTH {
                        return Err(syntax("exceeded max depth"));
                    }
                    let is_obj = c == b'{';
                    let close = if is_obj { b'}' } else { b']' };
                    i = skip_ws(raw, i + 1);
                    if raw.get(i) == Some(&close) {
                        i += 1;
                    } else {
                        if !stack.push(is_obj) {
                            return Err(syntax("exceeded max depth"));
                        }
                        if is_obj {
                            let (val_i, _, _) = canonical_key_len_and_hash(raw, i)?;
                            i = val_i;
                        }
                        continue 'value;
                    }
                }
                b'"' => {
                    let (next_i, _) = canonical_str_len(raw, i)?;
                    i = next_i;
                }
                b't' | b'f' | b'n' => {
                    i = scan_literal(raw, i).ok_or_else(|| syntax("invalid literal"))?;
                }
                _ => {
                    let n = scan_number(raw, i).ok_or_else(|| syntax("invalid character"))?;
                    let _ = canonical_number_len(raw.get(i..n).unwrap_or_default())?;
                    i = n;
                }
            }
        }
        skip_first_value = false;

        loop {
            i = skip_ws(raw, i);
            let Some(is_obj) = stack.last_is_obj() else {
                return Ok(i);
            };
            match (raw.get(i), is_obj) {
                (Some(b','), false) => {
                    i = skip_ws(raw, i + 1);
                    continue 'value;
                }
                (Some(b','), true) => {
                    let (val_i, _, _) = canonical_key_len_and_hash(raw, skip_ws(raw, i + 1))?;
                    i = val_i;
                    continue 'value;
                }
                (Some(b']'), false) | (Some(b'}'), true) => {
                    stack.pop();
                    i += 1;
                }
                (_, false) => return Err(syntax("expected ',' or ']'")),
                (_, true) => return Err(syntax("expected ',' or '}'")),
            }
        }
    }
}

enum OrderedScan {
    Done(Option<usize>),
    NeedDeep,
}

#[inline]
fn prev_key_slot<'a>(chunks: &'a mut [&mut [u32]], idx: usize) -> Option<&'a mut u32> {
    let mut rem = idx;
    for chunk in chunks.iter_mut() {
        if rem < chunk.len() {
            return chunk.get_mut(rem);
        }
        rem -= chunk.len();
    }
    None
}

/// Fast-path Pass 1: validates syntax/depth and computes the exact canonical
/// byte length with **zero heap allocations** whenever every object's keys are
/// already strictly ascending at **any** nesting depth up to [`MAX_DEPTH`].
///
/// Uses a 256-byte inline key table for object nesting depth `<= 64` (and
/// single-key objects at any depth) and spills to a cold stack-only
/// [`MAX_DEPTH`]-slot scanner when a multi-key object appears deeper than 64.
///
/// Returns `Ok(None)` when any object needs key deduplication or sorting.
fn scan_ordered_any(raw: &[u8]) -> Result<Option<usize>, Error> {
    let mut fast = [0_u32; 64];
    match scan_ordered_any_with(raw, &mut [fast.as_mut_slice()])? {
        OrderedScan::Done(v) => Ok(v),
        OrderedScan::NeedDeep => scan_ordered_any_deep(raw),
    }
}

#[cold]
#[inline(never)]
fn scan_ordered_any_deep(raw: &[u8]) -> Result<Option<usize>, Error> {
    // 3 * 3_334 = 10_002 >= MAX_DEPTH; each chunk is 13_336 B (< 16 KiB cap).
    const CHUNK: usize = 3_334;
    const _: () = assert!(CHUNK * 3 >= MAX_DEPTH);
    let mut p0 = [0_u32; CHUNK];
    let mut p1 = [0_u32; CHUNK];
    let mut p2 = [0_u32; CHUNK];
    match scan_ordered_any_with(
        raw,
        &mut [p0.as_mut_slice(), p1.as_mut_slice(), p2.as_mut_slice()],
    )? {
        OrderedScan::Done(v) => Ok(v),
        OrderedScan::NeedDeep => Ok(None),
    }
}

fn scan_ordered_any_with(raw: &[u8], prev_keys: &mut [&mut [u32]]) -> Result<OrderedScan, Error> {
    let mut stack = DepthBitStack::new();
    let mut obj_depth = 0_usize;
    let mut i = skip_ws(raw, 0);
    let mut total = 0_usize;
    let add = |total: &mut usize, n: usize| -> Result<(), Error> {
        *total = total
            .checked_add(n)
            .ok_or_else(|| syntax("value too large to re-encode"))?;
        Ok(())
    };

    'value: loop {
        let Some(&c) = raw.get(i) else {
            return Err(syntax("unexpected end of JSON input"));
        };
        match c {
            b'{' | b'[' => {
                if stack.len >= MAX_DEPTH {
                    return Err(syntax("exceeded max depth"));
                }
                let is_obj = c == b'{';
                let close = if is_obj { b'}' } else { b']' };
                i = skip_ws(raw, i + 1);
                if raw.get(i) == Some(&close) {
                    add(&mut total, 2)?;
                    i += 1;
                } else {
                    if !stack.push(is_obj) {
                        return Err(syntax("exceeded max depth"));
                    }
                    add(&mut total, 2)?; // '{'+'}' or '['+']'
                    if is_obj {
                        obj_depth += 1;
                        let key_pos = i;
                        let (next_i, klen, _) = canonical_key_len_and_hash(raw, key_pos)?;
                        if let Some(slot) = prev_key_slot(prev_keys, obj_depth - 1) {
                            *slot = to_u32(key_pos)?;
                        }
                        add(&mut total, klen)?;
                        add(&mut total, 1)?; // ':'
                        i = next_i;
                    }
                    continue 'value;
                }
            }
            b'"' => {
                let (next_i, slen) = canonical_str_len(raw, i)?;
                add(&mut total, slen)?;
                i = next_i;
            }
            b't' | b'f' | b'n' => {
                let n = scan_literal(raw, i).ok_or_else(|| syntax("invalid literal"))?;
                add(&mut total, n - i)?;
                i = n;
            }
            _ => {
                let n = scan_number(raw, i).ok_or_else(|| syntax("invalid character"))?;
                let nlen = canonical_number_len(raw.get(i..n).unwrap_or_default())?;
                add(&mut total, nlen)?;
                i = n;
            }
        }
        loop {
            i = skip_ws(raw, i);
            let Some(is_obj) = stack.last_is_obj() else {
                if i != raw.len() {
                    return Err(syntax("invalid character after top-level value"));
                }
                return Ok(OrderedScan::Done(Some(total)));
            };
            match (raw.get(i), is_obj) {
                (Some(b','), false) => {
                    add(&mut total, 1)?;
                    i = skip_ws(raw, i + 1);
                    continue 'value;
                }
                (Some(b','), true) => {
                    let key_pos = skip_ws(raw, i + 1);
                    let (next_i, klen, _) = canonical_key_len_and_hash(raw, key_pos)?;
                    let Some(slot) = prev_key_slot(prev_keys, obj_depth - 1) else {
                        return Ok(OrderedScan::NeedDeep);
                    };
                    if cmp_decoded_json_str(raw, *slot as usize, key_pos) != Ordering::Less {
                        return Ok(OrderedScan::Done(None));
                    }
                    *slot = to_u32(key_pos)?;
                    add(&mut total, 1)?; // ','
                    add(&mut total, klen)?;
                    add(&mut total, 1)?; // ':'
                    i = next_i;
                    continue 'value;
                }
                (Some(b']'), false) => {
                    stack.pop();
                    i += 1;
                }
                (Some(b'}'), true) => {
                    obj_depth = obj_depth.saturating_sub(1);
                    stack.pop();
                    i += 1;
                }
                (_, false) => return Err(syntax("expected ',' or ']'")),
                (_, true) => return Err(syntax("expected ',' or '}'")),
            }
        }
    }
}

/// Fast-path Pass 2: streams an already-validated, strictly-ascending JSON
/// value directly into `out` (already exact-reserved) with zero heap
/// allocations.
fn emit_ordered_any(raw: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let mut stack = DepthBitStack::new();
    let mut i = skip_ws(raw, 0);
    'value: loop {
        let Some(&c) = raw.get(i) else {
            return Err(syntax("unexpected end of JSON input"));
        };
        match c {
            b'{' | b'[' => {
                let is_obj = c == b'{';
                let close = if is_obj { b'}' } else { b']' };
                let next = skip_ws(raw, i + 1);
                if raw.get(next) == Some(&close) {
                    out.extend_from_slice(if is_obj { b"{}" } else { b"[]" });
                    i = next + 1;
                } else {
                    if !stack.push(is_obj) {
                        return Err(syntax("exceeded max depth"));
                    }
                    out.push(c);
                    if is_obj {
                        let key_end = write_canonical_str(raw, next, out)?;
                        let colon = skip_ws(raw, key_end);
                        out.push(b':');
                        i = skip_ws(raw, colon + 1);
                    } else {
                        i = next;
                    }
                    continue 'value;
                }
            }
            b'"' => {
                i = write_canonical_str(raw, i, out)?;
            }
            b't' | b'f' | b'n' => {
                let n = scan_literal(raw, i).ok_or_else(|| syntax("invalid literal"))?;
                out.extend_from_slice(raw.get(i..n).unwrap_or_default());
                i = n;
            }
            _ => {
                let n = scan_number(raw, i).ok_or_else(|| syntax("invalid character"))?;
                let buf = canonical_number_buf(raw.get(i..n).unwrap_or_default())?;
                out.extend_from_slice(buf.as_slice());
                i = n;
            }
        }
        loop {
            i = skip_ws(raw, i);
            let Some(is_obj) = stack.last_is_obj() else {
                return Ok(());
            };
            match (raw.get(i), is_obj) {
                (Some(b','), false) => {
                    out.push(b',');
                    i = skip_ws(raw, i + 1);
                    continue 'value;
                }
                (Some(b','), true) => {
                    out.push(b',');
                    let key_end = write_canonical_str(raw, skip_ws(raw, i + 1), out)?;
                    let colon = skip_ws(raw, key_end);
                    out.push(b':');
                    i = skip_ws(raw, colon + 1);
                    continue 'value;
                }
                (Some(b']'), false) => {
                    out.push(b']');
                    stack.pop();
                    i += 1;
                }
                (Some(b'}'), true) => {
                    out.push(b'}');
                    stack.pop();
                    i += 1;
                }
                (_, false) => return Err(syntax("expected ',' or ']'")),
                (_, true) => return Err(syntax("expected ',' or '}'")),
            }
        }
    }
}

/// Inline stack capacity for deduplicated members of currently open ancestor
/// objects (supports up to 64 active distinct keys in any order with zero heap
/// allocations).
const INLINE_OBJ_MEMBERS: usize = 64;
/// Inline stack capacity for simultaneously open non-empty JSON objects in the
/// general two-pass path (`320 * 40 B = 12.8 KiB < 16 KiB` stack-array cap).
/// Nested arrays are tracked purely via [`DepthBitStack`] (1 bit/level through
/// [`MAX_DEPTH`]) plus one [`ArrChain`] per contiguous array run, so any depth
/// of nested arrays around `<= 64` active distinct keys uses zero heap allocs.
const INLINE_OBJ_FRAMES: usize = 320;
/// Sentinel `val_canon_len` marking a member whose value exceeded `max_bytes`.
const OVER_BUDGET_LEN: usize = usize::MAX;
/// Empty slot marker in [`KeyIndex`] and unset `pending_dup_rel`.
const EMPTY_KEY_SLOT: u32 = u32::MAX;
/// Sentinel `EmitMember::out_start` marking a member whose emission exceeded
/// `out_limit` and must be overwritten by a later duplicate or replayed on `}`.
const DEFERRED_OUT: u32 = u32::MAX;

const PARSE_FLAG_REPLACED_PLACEHOLDER: u32 = 1 << 0;
const PARSE_FLAG_HAS_KEY_INDEX: u32 = 1 << 1;

/// Shared key-lookup interface for Pass 1 ([`ObjMember`]) and Pass 2
/// ([`EmitMember`]) object member buffers.
trait KeyedMember {
    fn key_hash(&self) -> u64;
    fn key_start(&self) -> u32;
}

/// Active deduplicated member inside an open object during Pass 1.
#[derive(Clone, Copy)]
struct ObjMember {
    key_hash: u64,
    val_canon_len: usize,
    key_start: u32,
    key_canon_len: u32,
}

impl ObjMember {
    const ZERO: Self = Self {
        key_hash: 0,
        val_canon_len: 0,
        key_start: 0,
        key_canon_len: 0,
    };
}

impl KeyedMember for ObjMember {
    #[inline]
    fn key_hash(&self) -> u64 {
        self.key_hash
    }

    #[inline]
    fn key_start(&self) -> u32 {
        self.key_start
    }
}

/// Active deduplicated member inside an open object during Pass 2, tracking its
/// emitted `key:value,` slice inside `out` (or [`DEFERRED_OUT`] when skipped on
/// overflow).
#[derive(Clone, Copy)]
struct EmitMember {
    key_hash: u64,
    key_start: u32,
    val_start: u32,
    out_start: u32,
    out_end: u32,
}

impl EmitMember {
    const ZERO: Self = Self {
        key_hash: 0,
        key_start: 0,
        val_start: 0,
        out_start: 0,
        out_end: 0,
    };
}

impl KeyedMember for EmitMember {
    #[inline]
    fn key_hash(&self) -> u64 {
        self.key_hash
    }

    #[inline]
    fn key_start(&self) -> u32 {
        self.key_start
    }
}

/// Open-addressed hash index for objects that spill past [`INLINE_OBJ_MEMBERS`],
/// keeping duplicate-key lookup O(1) amortized instead of O(k).
struct KeyIndex {
    slots: Vec<u32>,
}

impl KeyIndex {
    fn from_members<M: KeyedMember>(members: &[M]) -> Result<Self, Error> {
        let cap = (members.len().saturating_mul(4))
            .next_power_of_two()
            .max(64);
        let mut slots = Vec::new();
        slots.try_reserve_exact(cap).map_err(|e| oom(&e))?;
        slots.resize(cap, EMPTY_KEY_SLOT);
        let mut idx = Self { slots };
        for (pos, m) in members.iter().enumerate() {
            idx.insert_unique(m.key_hash(), u32::try_from(pos).unwrap_or(0));
        }
        Ok(idx)
    }

    fn grow<M: KeyedMember>(&mut self, members: &[M]) -> Result<(), Error> {
        let new_cap = self.slots.len().saturating_mul(2).max(64);
        let mut slots = Vec::new();
        slots.try_reserve_exact(new_cap).map_err(|e| oom(&e))?;
        slots.resize(new_cap, EMPTY_KEY_SLOT);
        self.slots = slots;
        for (pos, m) in members.iter().enumerate() {
            self.insert_unique(m.key_hash(), u32::try_from(pos).unwrap_or(0));
        }
        Ok(())
    }

    #[inline]
    fn insert_unique(&mut self, hash: u64, rel_idx: u32) {
        let mask = self.slots.len().saturating_sub(1);
        let mut p = usize::try_from(hash & u64::try_from(mask).unwrap_or(0)).unwrap_or(0);
        loop {
            let Some(slot) = self.slots.get_mut(p) else {
                return;
            };
            if *slot == EMPTY_KEY_SLOT {
                *slot = rel_idx;
                return;
            }
            p = (p + 1) & mask;
        }
    }

    fn find<M: KeyedMember>(
        &self,
        raw: &[u8],
        members: &[M],
        hash: u64,
        key_start: u32,
    ) -> Option<usize> {
        let mask = self.slots.len().saturating_sub(1);
        let mut p = usize::try_from(hash & u64::try_from(mask).unwrap_or(0)).unwrap_or(0);
        loop {
            let &entry = self.slots.get(p)?;
            if entry == EMPTY_KEY_SLOT {
                return None;
            }
            let rel = entry as usize;
            if let Some(m) = members.get(rel) {
                if m.key_hash() == hash
                    && cmp_decoded_json_str(raw, m.key_start() as usize, key_start as usize)
                        == Ordering::Equal
                {
                    return Some(rel);
                }
            }
            p = (p + 1) & mask;
        }
    }
}

/// Compact active object frame during Pass 1 (40 B; arrays live solely in
/// [`DepthBitStack`] + [`ArrChain`]).
#[derive(Clone, Copy)]
struct ParseObjFrame {
    pending_key_hash: u64,
    min_bytes: usize,
    mem_start: u32,
    pending_key_start: u32,
    pending_key_canon_len: u32,
    pending_dup_rel: u32,
    flags: u32,
}

const _: () = assert!(core::mem::size_of::<ParseObjFrame>() <= 40);

impl ParseObjFrame {
    const ZERO: Self = Self {
        pending_key_hash: 0,
        min_bytes: 0,
        mem_start: 0,
        pending_key_start: 0,
        pending_key_canon_len: 0,
        pending_dup_rel: EMPTY_KEY_SLOT,
        flags: 0,
    };

    #[inline]
    fn replaced_placeholder(self) -> bool {
        self.flags & PARSE_FLAG_REPLACED_PLACEHOLDER != 0
    }

    #[inline]
    fn has_key_index(self) -> bool {
        self.flags & PARSE_FLAG_HAS_KEY_INDEX != 0
    }
}

/// Running canonical byte sum for one contiguous chain of open nested arrays
/// (e.g. `[[[...]]]`) directly inside the enclosing object or root.
#[derive(Clone, Copy)]
struct ArrChain {
    canon_len: usize,
    replaced_placeholder: bool,
}

const _: () = assert!(core::mem::size_of::<ArrChain>() <= 16);

impl ArrChain {
    const ZERO: Self = Self {
        canon_len: 0,
        replaced_placeholder: false,
    };
}

#[derive(Clone, Copy)]
struct FinishedVal {
    canon_len: usize,
    over_budget: bool,
}

#[derive(Clone, Copy)]
enum PlanStep {
    NextValue,
    ContinueArr,
    Closed(FinishedVal),
}

#[inline]
fn to_u32(n: usize) -> Result<u32, Error> {
    u32::try_from(n)
        .ok()
        .ok_or_else(|| syntax("value too large to re-encode"))
}

/// Finds an existing member with decoded key equal to `raw[key_start]` in
/// `members`.
fn find_member_rel<M: KeyedMember>(
    raw: &[u8],
    members: &[M],
    key_index: Option<&KeyIndex>,
    key_hash: u64,
    key_start: u32,
) -> Option<usize> {
    if let Some(idx) = key_index {
        return idx.find(raw, members, key_hash, key_start);
    }
    members.iter().position(|m| {
        m.key_hash() == key_hash
            && cmp_decoded_json_str(raw, m.key_start() as usize, key_start as usize)
                == Ordering::Equal
    })
}

/// Mutable state threaded across Pass 1 helpers of the general two-pass
/// canonicaliser.
///
/// Tracks the cumulative irreducible minimum canonical bytes (`active_min`)
/// across **all** currently open ancestor objects and array chains so deep
/// multi-object nesting (e.g. 5 nested 15-member objects inside an outer
/// overwritten duplicate) bails out via zero-alloc [`validate_json_segment`]
/// before `pending_members` or `KeyIndex` can ever spill to the heap.
struct GeneralPlanner<'a> {
    raw: &'a [u8],
    max_bytes: usize,
    active_min: usize,
    stack: DepthBitStack,
    obj_frames: SmallBuf<ParseObjFrame, INLINE_OBJ_FRAMES>,
    arr_chains: SmallBuf<ArrChain, INLINE_OBJ_FRAMES>,
    pending_members: SmallBuf<ObjMember, INLINE_OBJ_MEMBERS>,
    key_indexes: Vec<KeyIndex>,
}

impl<'a> GeneralPlanner<'a> {
    fn new(raw: &'a [u8], max_bytes: usize) -> Self {
        Self {
            raw,
            max_bytes,
            active_min: 0,
            stack: DepthBitStack::new(),
            obj_frames: SmallBuf::new(ParseObjFrame::ZERO),
            arr_chains: SmallBuf::new(ArrChain::ZERO),
            pending_members: SmallBuf::new(ObjMember::ZERO),
            key_indexes: Vec::new(),
        }
    }

    /// Parses either a complete scalar/empty/skipped value (`Ok(Some(v))`) or
    /// opens a non-empty container (`Ok(None)`), advancing `*i`.
    fn parse_next(&mut self, i: &mut usize) -> Result<Option<FinishedVal>, Error> {
        let Some(&c) = self.raw.get(*i) else {
            return Err(syntax("unexpected end of JSON input"));
        };
        if !matches!(c, b'{' | b'[') {
            return self.parse_scalar(c, i).map(Some);
        }
        if self.stack.len >= MAX_DEPTH {
            return Err(syntax("exceeded max depth"));
        }
        let is_obj = c == b'{';
        let close = if is_obj { b'}' } else { b']' };
        let next = skip_ws(self.raw, *i + 1);
        if self.raw.get(next) == Some(&close) {
            *i = next + 1;
            return Ok(Some(FinishedVal {
                canon_len: 2,
                over_budget: 2 > self.max_bytes,
            }));
        }
        if is_obj {
            self.open_object(next, i)
        } else {
            self.open_array(next, i)
        }
    }

    fn parse_scalar(&self, c: u8, i: &mut usize) -> Result<FinishedVal, Error> {
        let (next_i, clen) = match c {
            b'"' => canonical_str_len(self.raw, *i)?,
            b't' | b'f' | b'n' => {
                let n = scan_literal(self.raw, *i).ok_or_else(|| syntax("invalid literal"))?;
                (n, n - *i)
            }
            _ => {
                let n = scan_number(self.raw, *i).ok_or_else(|| syntax("invalid character"))?;
                let nlen = canonical_number_len(self.raw.get(*i..n).unwrap_or_default())?;
                (n, nlen)
            }
        };
        if clen == OVER_BUDGET_LEN {
            return Err(syntax("value too large to re-encode"));
        }
        *i = next_i;
        Ok(FinishedVal {
            canon_len: clen,
            over_budget: clen > self.max_bytes,
        })
    }

    fn open_object(&mut self, key_pos: usize, i: &mut usize) -> Result<Option<FinishedVal>, Error> {
        let (val_i, key_canon_len, key_hash) = canonical_key_len_and_hash(self.raw, key_pos)?;
        let key_start = to_u32(key_pos)?;
        let key_canon_u32 = to_u32(key_canon_len)?;
        let first_min = 2_usize.saturating_add(key_canon_len).saturating_add(2);
        let parent_is_obj = self.stack.last_is_obj() == Some(true);
        let net_add = first_min.saturating_sub(usize::from(parent_is_obj));
        let next_active = self.active_min.saturating_add(net_add);

        if next_active > self.max_bytes {
            if self.obj_frames.len() == 0 {
                return Err(budget_exceeded());
            }
            let end = validate_json_segment(
                self.raw,
                val_i,
                self.stack.len,
                ValidateMode::ObjMemberValue,
            )?;
            *i = end;
            return Ok(Some(FinishedVal {
                canon_len: 0,
                over_budget: true,
            }));
        }

        let mem_start = to_u32(self.pending_members.len())?;
        self.obj_frames.push(ParseObjFrame {
            pending_key_hash: key_hash,
            min_bytes: first_min,
            mem_start,
            pending_key_start: key_start,
            pending_key_canon_len: key_canon_u32,
            pending_dup_rel: EMPTY_KEY_SLOT,
            flags: if parent_is_obj {
                PARSE_FLAG_REPLACED_PLACEHOLDER
            } else {
                0
            },
        })?;
        if !self.stack.push(true) {
            return Err(syntax("exceeded max depth"));
        }
        self.active_min = next_active;
        *i = val_i;
        Ok(None)
    }

    fn open_array(
        &mut self,
        first_elem_pos: usize,
        i: &mut usize,
    ) -> Result<Option<FinishedVal>, Error> {
        let prev_is_obj = self.stack.last_is_obj() == Some(true);
        let prev_is_arr = self.stack.last_is_obj() == Some(false);
        let net_add = if prev_is_obj { 1 } else { 2 };
        let next_active = self.active_min.saturating_add(net_add);

        if next_active > self.max_bytes {
            if self.obj_frames.len() == 0 {
                return Err(budget_exceeded());
            }
            let end = validate_json_segment(self.raw, *i, self.stack.len, ValidateMode::Value)?;
            *i = end;
            return Ok(Some(FinishedVal {
                canon_len: 0,
                over_budget: true,
            }));
        }

        if prev_is_arr {
            let Some(chain) = self.arr_chains.last_mut() else {
                return Err(syntax("internal: missing array chain"));
            };
            chain.canon_len = chain
                .canon_len
                .checked_add(2)
                .filter(|&n| n != OVER_BUDGET_LEN)
                .ok_or_else(|| syntax("value too large to re-encode"))?;
        } else {
            self.arr_chains.push(ArrChain {
                canon_len: 2,
                replaced_placeholder: prev_is_obj,
            })?;
        }
        if !self.stack.push(false) {
            return Err(syntax("exceeded max depth"));
        }
        self.active_min = next_active;
        *i = first_elem_pos;
        Ok(None)
    }

    /// Attaches one finished child value into the innermost open container.
    /// Returns `Ok(true)` when the enclosing array chain exceeded `max_bytes`
    /// and must immediately bail out via [`Self::bail_over_budget_arr`].
    fn attach_to_top(&mut self, finished: FinishedVal) -> Result<bool, Error> {
        match self.stack.last_is_obj() {
            Some(false) => {
                if finished.over_budget {
                    return Ok(true);
                }
                let next_active = self.active_min.saturating_add(finished.canon_len);
                if next_active > self.max_bytes {
                    return Ok(true);
                }
                let Some(chain) = self.arr_chains.last_mut() else {
                    return Err(syntax("internal: missing array chain"));
                };
                chain.canon_len = chain
                    .canon_len
                    .checked_add(finished.canon_len)
                    .filter(|&n| n != OVER_BUDGET_LEN)
                    .ok_or_else(|| syntax("value too large to re-encode"))?;
                self.active_min = next_active;
                Ok(false)
            }
            Some(true) => {
                let Some(frame) = self.obj_frames.last_mut() else {
                    return Err(syntax("internal: missing object frame"));
                };
                let mem_start = frame.mem_start as usize;
                let member = ObjMember {
                    key_hash: frame.pending_key_hash,
                    val_canon_len: if finished.over_budget {
                        OVER_BUDGET_LEN
                    } else {
                        finished.canon_len
                    },
                    key_start: frame.pending_key_start,
                    key_canon_len: frame.pending_key_canon_len,
                };
                if frame.pending_dup_rel != EMPTY_KEY_SLOT {
                    let abs = mem_start + frame.pending_dup_rel as usize;
                    if let Some(slot) = self.pending_members.as_mut_slice().get_mut(abs) {
                        *slot = member;
                    }
                    return Ok(false);
                }
                let rel = self.pending_members.len() - mem_start;
                self.pending_members.push(member)?;
                if frame.has_key_index() {
                    if let Some(idx) = self.key_indexes.last_mut() {
                        let members = self
                            .pending_members
                            .as_slice()
                            .get(mem_start..)
                            .unwrap_or_default();
                        if members.len().saturating_mul(2) >= idx.slots.len() {
                            idx.grow(members)?;
                        } else {
                            idx.insert_unique(member.key_hash, to_u32(rel)?);
                        }
                    }
                } else if rel + 1 > INLINE_OBJ_MEMBERS {
                    let members = self
                        .pending_members
                        .as_slice()
                        .get(mem_start..)
                        .unwrap_or_default();
                    self.key_indexes.push(KeyIndex::from_members(members)?);
                    frame.flags |= PARSE_FLAG_HAS_KEY_INDEX;
                }
                Ok(false)
            }
            None => Ok(false),
        }
    }

    /// Bails out of the entire innermost contiguous array chain back to its
    /// enclosing object using zero-alloc syntax validation.
    fn bail_over_budget_arr(&mut self, i: &mut usize) -> Result<FinishedVal, Error> {
        if self.obj_frames.len() == 0 {
            return Err(budget_exceeded());
        }
        let mut arr_count = 0_usize;
        while self.stack.last_is_obj() == Some(false) {
            self.stack.pop();
            arr_count += 1;
        }
        let Some(chain) = self.arr_chains.pop() else {
            return Err(syntax("internal: unbalanced array chain"));
        };
        let contrib = chain
            .canon_len
            .saturating_sub(usize::from(chain.replaced_placeholder));
        self.active_min = self.active_min.saturating_sub(contrib);
        let end = validate_json_segment(
            self.raw,
            *i,
            self.stack.len,
            ValidateMode::AfterArrs { count: arr_count },
        )?;
        *i = end;
        Ok(FinishedVal {
            canon_len: 0,
            over_budget: true,
        })
    }

    /// Closes the innermost open object frame at `raw[*i] == b'}'`, discarding
    /// its member list immediately and returning only its exact canonical
    /// length.
    fn close_top_object(&mut self, i: &mut usize) -> Result<FinishedVal, Error> {
        let Some(frame) = self.obj_frames.pop() else {
            return Err(syntax("internal: unbalanced object"));
        };
        self.stack.pop();
        if frame.has_key_index() {
            let _ = self.key_indexes.pop();
        }
        let contrib = frame
            .min_bytes
            .saturating_sub(usize::from(frame.replaced_placeholder()));
        self.active_min = self.active_min.saturating_sub(contrib);
        *i += 1;

        let mem_start = frame.mem_start as usize;
        let members = self
            .pending_members
            .as_slice()
            .get(mem_start..)
            .unwrap_or_default();

        let mut obj_over_budget = false;
        let mut obj_len = 2_usize; // '{' + '}'
        for (idx, m) in members.iter().enumerate() {
            if m.val_canon_len == OVER_BUDGET_LEN {
                obj_over_budget = true;
            } else if !obj_over_budget {
                let add = usize::from(idx > 0)
                    .checked_add(m.key_canon_len as usize)
                    .and_then(|n| n.checked_add(1))
                    .and_then(|n| n.checked_add(m.val_canon_len))
                    .ok_or_else(|| syntax("value too large to re-encode"))?;
                obj_len = obj_len
                    .checked_add(add)
                    .filter(|&n| n != OVER_BUDGET_LEN)
                    .ok_or_else(|| syntax("value too large to re-encode"))?;
                if obj_len > self.max_bytes {
                    obj_over_budget = true;
                }
            }
        }

        self.pending_members.truncate(mem_start);
        if obj_over_budget && self.obj_frames.len() == 0 {
            return Err(budget_exceeded());
        }
        Ok(FinishedVal {
            canon_len: obj_len,
            over_budget: obj_over_budget,
        })
    }

    fn step_after_arr_value(
        &mut self,
        next_byte: Option<u8>,
        i: &mut usize,
    ) -> Result<PlanStep, Error> {
        match next_byte {
            Some(b',') => {
                let next_active = self.active_min.saturating_add(1);
                if next_active > self.max_bytes {
                    return self.bail_over_budget_arr(i).map(PlanStep::Closed);
                }
                let Some(chain) = self.arr_chains.last_mut() else {
                    return Err(syntax("internal: missing array chain"));
                };
                chain.canon_len = chain
                    .canon_len
                    .checked_add(1)
                    .filter(|&n| n != OVER_BUDGET_LEN)
                    .ok_or_else(|| syntax("value too large to re-encode"))?;
                self.active_min = next_active;
                *i = skip_ws(self.raw, *i + 1);
                Ok(PlanStep::NextValue)
            }
            Some(b']') => {
                self.stack.pop();
                *i += 1;
                if self.stack.last_is_obj() == Some(false) {
                    return Ok(PlanStep::ContinueArr);
                }
                let Some(chain) = self.arr_chains.pop() else {
                    return Err(syntax("internal: unbalanced array chain"));
                };
                let contrib = chain
                    .canon_len
                    .saturating_sub(usize::from(chain.replaced_placeholder));
                self.active_min = self.active_min.saturating_sub(contrib);
                Ok(PlanStep::Closed(FinishedVal {
                    canon_len: chain.canon_len,
                    over_budget: chain.canon_len > self.max_bytes,
                }))
            }
            _ => Err(syntax("expected ',' or ']'")),
        }
    }

    fn step_after_obj_value(
        &mut self,
        next_byte: Option<u8>,
        i: &mut usize,
    ) -> Result<PlanStep, Error> {
        match next_byte {
            Some(b',') => {
                let key_pos = skip_ws(self.raw, *i + 1);
                let (val_i, key_canon_len, key_hash) =
                    canonical_key_len_and_hash(self.raw, key_pos)?;
                let key_start = to_u32(key_pos)?;
                let key_canon_u32 = to_u32(key_canon_len)?;

                let Some(frame_copy) = self.obj_frames.as_slice().last().copied() else {
                    return Err(syntax("internal: missing object frame"));
                };
                let mem_start = frame_copy.mem_start as usize;
                let members = self
                    .pending_members
                    .as_slice()
                    .get(mem_start..)
                    .unwrap_or_default();
                let key_index = frame_copy
                    .has_key_index()
                    .then(|| self.key_indexes.last())
                    .flatten();
                let dup_rel = find_member_rel(self.raw, members, key_index, key_hash, key_start);

                if dup_rel.is_none() {
                    let min_add = 1_usize.saturating_add(key_canon_len).saturating_add(2);
                    let next_active = self.active_min.saturating_add(min_add);
                    if next_active > self.max_bytes {
                        if self.obj_frames.len() <= 1 {
                            return Err(budget_exceeded());
                        }
                        let _ = self.obj_frames.pop();
                        self.stack.pop();
                        if frame_copy.has_key_index() {
                            let _ = self.key_indexes.pop();
                        }
                        let contrib = frame_copy
                            .min_bytes
                            .saturating_sub(usize::from(frame_copy.replaced_placeholder()));
                        self.active_min = self.active_min.saturating_sub(contrib);
                        self.pending_members.truncate(mem_start);
                        let end = validate_json_segment(
                            self.raw,
                            val_i,
                            self.stack.len,
                            ValidateMode::ObjMemberValue,
                        )?;
                        *i = end;
                        return Ok(PlanStep::Closed(FinishedVal {
                            canon_len: 0,
                            over_budget: true,
                        }));
                    }
                    self.active_min = next_active;
                    if let Some(frame) = self.obj_frames.last_mut() {
                        frame.min_bytes = frame.min_bytes.saturating_add(min_add);
                    }
                }

                if let Some(frame) = self.obj_frames.last_mut() {
                    frame.pending_key_start = key_start;
                    frame.pending_key_hash = key_hash;
                    frame.pending_key_canon_len = key_canon_u32;
                    frame.pending_dup_rel = dup_rel
                        .and_then(|r| u32::try_from(r).ok())
                        .unwrap_or(EMPTY_KEY_SLOT);
                }
                *i = val_i;
                Ok(PlanStep::NextValue)
            }
            Some(b'}') => self.close_top_object(i).map(PlanStep::Closed),
            _ => Err(syntax("expected ',' or '}'")),
        }
    }

    /// Advances past `,`, `]`, or `}` after attaching a value to the top
    /// container.
    fn step_after_value(&mut self, i: &mut usize) -> Result<PlanStep, Error> {
        *i = skip_ws(self.raw, *i);
        let next_byte = self.raw.get(*i).copied();
        match self.stack.last_is_obj() {
            Some(false) => self.step_after_arr_value(next_byte, i),
            Some(true) => self.step_after_obj_value(next_byte, i),
            None => Err(syntax("internal: empty frame stack")),
        }
    }
}

/// Pass 1 of the general two-pass canonicaliser: iterative, zero `Val` AST,
/// zero sibling plan retention (O(depth) live working set, O(1) duplicate
/// replacement), cumulative active-ancestor budget enforcement, and zero heap
/// allocations through 64 active distinct keys at arbitrary array depth.
fn measure_general_any(raw: &[u8], max_bytes: usize) -> Result<usize, Error> {
    let _ = to_u32(raw.len())?;
    let mut p = GeneralPlanner::new(raw, max_bytes);
    let mut i = skip_ws(raw, 0);

    loop {
        let Some(mut finished) = p.parse_next(&mut i)? else {
            continue;
        };
        loop {
            if p.stack.len == 0 {
                debug_assert_eq!(p.active_min, 0);
                i = skip_ws(raw, i);
                if i != raw.len() {
                    return Err(syntax("invalid character after top-level value"));
                }
                if finished.over_budget || finished.canon_len > max_bytes {
                    return Err(budget_exceeded());
                }
                return Ok(finished.canon_len);
            }
            let mut step = if p.attach_to_top(finished)? {
                PlanStep::Closed(p.bail_over_budget_arr(&mut i)?)
            } else {
                p.step_after_value(&mut i)?
            };
            while matches!(step, PlanStep::ContinueArr) {
                step = p.step_after_value(&mut i)?;
            }
            match step {
                PlanStep::Closed(closed) => finished = closed,
                PlanStep::NextValue => break,
                PlanStep::ContinueArr => {}
            }
        }
    }
}

/// Emits one scalar token (string, literal, or number) at `raw[i]` into `out`
/// ONLY if it fits within `out_limit`. Returns `Ok(Some(next_i))` on success,
/// or `Ok(None)` without extending `out` past `out_limit` on overflow.
fn try_emit_scalar_token(
    raw: &[u8],
    i: usize,
    c: u8,
    out: &mut Vec<u8>,
    out_limit: usize,
) -> Result<Option<usize>, Error> {
    match c {
        b'"' => try_write_canonical_str(raw, i, out, out_limit),
        b't' | b'f' | b'n' => {
            let n = scan_literal(raw, i).ok_or_else(|| syntax("invalid literal"))?;
            let slice = raw.get(i..n).unwrap_or_default();
            if out.len().saturating_add(slice.len()) > out_limit {
                return Ok(None);
            }
            out.extend_from_slice(slice);
            Ok(Some(n))
        }
        _ => {
            let n = scan_number(raw, i).ok_or_else(|| syntax("invalid character"))?;
            let buf = canonical_number_buf(raw.get(i..n).unwrap_or_default())?;
            if out.len().saturating_add(buf.as_slice().len()) > out_limit {
                return Ok(None);
            }
            out.extend_from_slice(buf.as_slice());
            Ok(Some(n))
        }
    }
}

/// Skips a previously-validated JSON string starting at `raw[i] == b'"'`,
/// returning the index just past the closing quote.
#[inline]
fn skip_valid_string(raw: &[u8], mut i: usize) -> usize {
    i += 1;
    while let Some(&c) = raw.get(i) {
        match c {
            b'"' => return i + 1,
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
    raw.len()
}

/// Skips a previously-validated JSON value starting at `raw[start]`
/// (whitespace already skipped), returning the index just past the value.
fn skip_valid_value(raw: &[u8], start: usize) -> usize {
    let Some(&c) = raw.get(start) else {
        return start;
    };
    match c {
        b'"' => skip_valid_string(raw, start),
        b'{' | b'[' => {
            let mut depth = 1_usize;
            let mut i = start + 1;
            while let Some(&b) = raw.get(i) {
                match b {
                    b'"' => i = skip_valid_string(raw, i),
                    b'{' | b'[' => {
                        depth += 1;
                        i += 1;
                    }
                    b'}' | b']' => {
                        depth -= 1;
                        i += 1;
                        if depth == 0 {
                            return i;
                        }
                    }
                    _ => i += 1,
                }
            }
            raw.len()
        }
        _ => {
            let mut i = start + 1;
            while let Some(&b) = raw.get(i) {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}') {
                    break;
                }
                i += 1;
            }
            i
        }
    }
}

/// Skips the remainder of `arr_count` nested previously-validated open arrays
/// starting right after one element (at optional whitespace followed by `,` or
/// `]`), returning the index just past the outermost `]`.
fn skip_valid_after_arrs(raw: &[u8], mut i: usize, mut arr_count: usize) -> usize {
    while arr_count > 0 {
        i = skip_ws(raw, i);
        match raw.get(i) {
            Some(b',') => {
                i = skip_valid_value(raw, skip_ws(raw, i + 1));
            }
            Some(b']') => {
                arr_count -= 1;
                i += 1;
            }
            _ => return raw.len(),
        }
    }
    i
}

/// Skips a previously-validated object member's value starting at `val_pos`
/// and the remainder of its enclosing object up to and including `}`.
fn skip_valid_obj_member_and_rest(raw: &[u8], mut i: usize) -> usize {
    i = skip_valid_value(raw, i);
    loop {
        i = skip_ws(raw, i);
        match raw.get(i) {
            Some(b',') => {
                let key_end = skip_valid_string(raw, skip_ws(raw, i + 1));
                let colon = skip_ws(raw, key_end);
                i = skip_valid_value(raw, skip_ws(raw, colon + 1));
            }
            Some(b'}') => return i + 1,
            _ => return raw.len(),
        }
    }
}

/// Permutes the contiguous `key:value,` member slices inside
/// `out[obj_body_start..]` into ascending decoded UTF-8 key order **in place**
/// with zero extra allocations and zero child rescanning.
///
/// Charges every byte rotated and member slot scanned against `move_work` /
/// `move_budget` and returns `false` if continuing would exceed the linear-time
/// work budget (triggering the zero-rotation [`PieceEmitter`] fallback).
fn permute_members_in_place(
    raw: &[u8],
    out: &mut [u8],
    members: &mut [EmitMember],
    obj_body_start: usize,
    move_work: &mut usize,
    move_budget: usize,
) -> bool {
    members.sort_unstable_by(|a, b| {
        cmp_decoded_json_str(raw, a.key_start as usize, b.key_start as usize)
    });
    let mut cursor = obj_body_start;
    let count = members.len();
    for target_idx in 0..count {
        let Some(&m) = members.get(target_idx) else {
            break;
        };
        let src_start = m.out_start as usize;
        let src_end = m.out_end as usize;
        let seg_len = src_end.saturating_sub(src_start);
        if src_start > cursor {
            let work = src_end
                .saturating_sub(cursor)
                .saturating_add(count.saturating_sub(target_idx + 1));
            *move_work = move_work.saturating_add(work);
            if *move_work > move_budget {
                return false;
            }
            if let Some(span) = out.get_mut(cursor..src_end) {
                span.rotate_right(seg_len);
            }
            let shift = u32::try_from(seg_len).unwrap_or(0);
            let src_start_u32 = m.out_start;
            if let Some(rest) = members.get_mut(target_idx + 1..) {
                for other in rest {
                    if other.out_start < src_start_u32 {
                        other.out_start = other.out_start.saturating_add(shift);
                        other.out_end = other.out_end.saturating_add(shift);
                    }
                }
            }
        }
        cursor = cursor.saturating_add(seg_len);
    }
    true
}

/// Scans the previously-validated JSON value starting at `raw[start]` for at
/// most `limit` raw bytes.
///
/// Returns `Ok(exact_raw_len)` if the value ends within `<= limit` bytes
/// (`end - start <= limit`), or `Err(())` if it strictly exceeds `limit` raw
/// bytes (`end - start > limit`).
fn probe_valid_value_len(raw: &[u8], start: usize, limit: usize) -> Result<usize, ()> {
    let max_end = start.saturating_add(limit).min(raw.len());
    let Some(&c) = raw.get(start) else {
        return Ok(0);
    };
    match c {
        b'"' => {
            let mut i = start + 1;
            while i < max_end {
                let Some(&b) = raw.get(i) else {
                    break;
                };
                match b {
                    b'"' => return Ok(i + 1 - start),
                    b'\\' => i += 2,
                    _ => i += 1,
                }
            }
            Err(())
        }
        b'{' | b'[' => {
            let mut depth = 1_usize;
            let mut i = start + 1;
            while i < max_end {
                let Some(&b) = raw.get(i) else {
                    break;
                };
                match b {
                    b'"' => {
                        i += 1;
                        while i < max_end {
                            let Some(&sb) = raw.get(i) else {
                                break;
                            };
                            match sb {
                                b'"' => {
                                    i += 1;
                                    break;
                                }
                                b'\\' => i += 2,
                                _ => i += 1,
                            }
                        }
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        i += 1;
                    }
                    b'}' | b']' => {
                        depth -= 1;
                        i += 1;
                        if depth == 0 {
                            return Ok(i - start);
                        }
                    }
                    _ => i += 1,
                }
            }
            Err(())
        }
        _ => {
            let mut i = start + 1;
            while i <= max_end {
                match raw.get(i).copied() {
                    None => return Ok(i - start),
                    Some(b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}') => {
                        return Ok(i - start);
                    }
                    Some(_) => i += 1,
                }
            }
            Err(())
        }
    }
}

const EMIT_FLAG_OUT_IN_SORTED_ORDER: u32 = 1 << 0;
const EMIT_FLAG_HAS_KEY_INDEX: u32 = 1 << 1;
const EMIT_FLAG_SHRANK_DUP: u32 = 1 << 2;
const EMIT_FLAG_REPLAYING: u32 = 1 << 3;
const EMIT_FLAG_REPLACED_PLACEHOLDER: u32 = 1 << 4;
const EMIT_FLAG_HAS_DEFERRED: u32 = 1 << 5;
const EMIT_FLAG_IN_EVICT_LIST: u32 = 1 << 6;

/// Minimum irreducible byte tracker for one contiguous run of nested open
/// arrays in Pass 2 (`8 B`, `8 * 320 = 2.5 KiB`).
#[derive(Clone, Copy)]
struct EmitArrChain {
    min_bytes: u32,
    replaced_placeholder: bool,
}

const _: () = assert!(core::mem::size_of::<EmitArrChain>() <= 8);

impl EmitArrChain {
    const ZERO: Self = Self {
        min_bytes: 0,
        replaced_placeholder: false,
    };
}

/// Compact active object frame during Pass 2 (`48 B`, `48 * 320 = 15.36 KiB <
/// 16 KiB` stack-array cap; arrays live in [`DepthBitStack`] + [`EmitArrChain`]).
///
/// While `EMIT_FLAG_REPLAYING` is set, `pending_key_start` stores `obj_end`
/// (raw offset just past `}`), `pending_val_start` stores `replay_idx`
/// (relative index in `emit_members[mem_start..]`), and `pending_dup_rel`
/// stores the relative index of the currently replaying deferred member.
#[derive(Clone, Copy)]
struct EmitObjFrame {
    pending_key_hash: u64,
    min_bytes: u32,
    mem_start: u32,
    out_open: u32,
    pending_out_start: u32,
    pending_key_start: u32,
    pending_val_start: u32,
    pending_dup_rel: u32,
    pending_erased_len: u32,
    deferred_count: u32,
    flags: u32,
}

const _: () = assert!(core::mem::size_of::<EmitObjFrame>() <= 48);

impl EmitObjFrame {
    const ZERO: Self = Self {
        pending_key_hash: 0,
        min_bytes: 0,
        mem_start: 0,
        out_open: 0,
        pending_out_start: 0,
        pending_key_start: 0,
        pending_val_start: 0,
        pending_dup_rel: EMPTY_KEY_SLOT,
        pending_erased_len: 0,
        deferred_count: 0,
        flags: 0,
    };

    #[inline]
    fn out_in_sorted_order(self) -> bool {
        self.flags & EMIT_FLAG_OUT_IN_SORTED_ORDER != 0
    }

    #[inline]
    fn has_key_index(self) -> bool {
        self.flags & EMIT_FLAG_HAS_KEY_INDEX != 0
    }

    #[inline]
    fn shrank_dup(self) -> bool {
        self.flags & EMIT_FLAG_SHRANK_DUP != 0
    }

    #[inline]
    fn is_replaying(self) -> bool {
        self.flags & EMIT_FLAG_REPLAYING != 0
    }

    #[inline]
    fn replaced_placeholder(self) -> bool {
        self.flags & EMIT_FLAG_REPLACED_PLACEHOLDER != 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EmittedVal {
    /// Value emitted cleanly; carries its irreducible byte length (`0` when a
    /// nested array's bytes were already accumulated into the parent chain).
    Ok(usize),
    OverBudget,
    AlreadyHandled,
}

#[derive(Clone, Copy)]
enum BeginEmit {
    Value,
    Deferred,
    NeedPieceTable,
}

#[derive(Clone, Copy)]
enum EmitStep {
    NextValue,
    LoopSameObj,
    Closed(EmittedVal),
    NeedPieceTable,
}

/// Single-pass streaming emitter for Pass 2 (`emit_general_any`): emits every
/// object member `key:value,` directly into the exact-reserved `out` buffer
/// without pre-scanning child values, enforcing cumulative active-ancestor
/// minimum byte budgets (including exact emitted lengths of completed array
/// elements) so discarded/overwritten inner objects never spill `SmallBuf` or
/// allocate a `KeyIndex`, and bailing out to the zero-rotation [`PieceEmitter`]
/// whenever in-place slice rotations, shifts, or deferred replays exceed
/// `4 * max(raw.len(), exact_len)`.
struct GeneralEmitter<'a> {
    raw: &'a [u8],
    out: &'a mut Vec<u8>,
    exact_len: usize,
    out_limit: usize,
    active_min: usize,
    move_work: usize,
    move_budget: usize,
    stack: DepthBitStack,
    obj_frames: SmallBuf<EmitObjFrame, INLINE_OBJ_FRAMES>,
    arr_chains: SmallBuf<EmitArrChain, INLINE_OBJ_FRAMES>,
    emit_members: SmallBuf<EmitMember, INLINE_OBJ_MEMBERS>,
    key_indexes: Vec<KeyIndex>,
}

impl<'a> GeneralEmitter<'a> {
    fn new(raw: &'a [u8], out: &'a mut Vec<u8>, exact_len: usize, out_limit: usize) -> Self {
        Self {
            raw,
            out,
            exact_len,
            out_limit,
            active_min: 0,
            move_work: 0,
            move_budget: raw.len().max(exact_len).saturating_mul(4).max(1_024),
            stack: DepthBitStack::new(),
            obj_frames: SmallBuf::new(EmitObjFrame::ZERO),
            arr_chains: SmallBuf::new(EmitArrChain::ZERO),
            emit_members: SmallBuf::new(EmitMember::ZERO),
            key_indexes: Vec::new(),
        }
    }

    fn push_member_and_index(&mut self, mem_start: usize, member: EmitMember) -> Result<(), Error> {
        let rel = self.emit_members.len() - mem_start;
        self.emit_members.push(member)?;
        let Some(frame) = self.obj_frames.last_mut() else {
            return Err(syntax("internal: missing emit object frame"));
        };
        if frame.has_key_index() {
            if let Some(idx) = self.key_indexes.last_mut() {
                let members = self
                    .emit_members
                    .as_slice()
                    .get(mem_start..)
                    .unwrap_or_default();
                if members.len().saturating_mul(2) >= idx.slots.len() {
                    idx.grow(members)?;
                } else {
                    idx.insert_unique(member.key_hash, to_u32(rel)?);
                }
            }
        } else if rel + 1 > INLINE_OBJ_MEMBERS {
            let members = self
                .emit_members
                .as_slice()
                .get(mem_start..)
                .unwrap_or_default();
            self.key_indexes.push(KeyIndex::from_members(members)?);
            frame.flags |= EMIT_FLAG_HAS_KEY_INDEX;
        }
        Ok(())
    }

    /// Erases a previously emitted member slice `[old_start..old_end)` from
    /// `self.out`, shifting subsequent members in the same object down.
    /// Records `pending_erased_len` only if another member is already deferred
    /// in this frame so `EMIT_FLAG_SHRANK_DUP` is set strictly when a
    /// post-defer duplicate overwrite frees live bytes (`new_len < old_len`).
    /// Returns `false` if shifting would exceed the linear-time work budget.
    fn erase_emitted_member(&mut self, mem_start: usize, rel: usize) -> bool {
        let abs = mem_start + rel;
        let Some(&old) = self.emit_members.as_slice().get(abs) else {
            return true;
        };
        if old.out_start == DEFERRED_OUT {
            if let Some(frame) = self.obj_frames.last_mut() {
                frame.pending_erased_len = 0;
            }
            return true;
        }
        let old_start = old.out_start as usize;
        let old_end = old.out_end as usize;
        let cur_end = self.out.len();
        let old_len = old_end.saturating_sub(old_start);
        if old_end == cur_end {
            self.out.truncate(old_start);
        } else if old_start <= old_end && old_end <= cur_end {
            let member_count = self.emit_members.len().saturating_sub(mem_start);
            let work = cur_end
                .saturating_sub(old_start)
                .saturating_add(member_count);
            self.move_work = self.move_work.saturating_add(work);
            if self.move_work > self.move_budget {
                return false;
            }
            self.out.copy_within(old_end..cur_end, old_start);
            self.out.truncate(cur_end.saturating_sub(old_len));
            let shift = u32::try_from(old_len).unwrap_or(0);
            let old_end_u32 = old.out_end;
            if let Some(slice) = self.emit_members.as_mut_slice().get_mut(mem_start..) {
                for other in slice {
                    if other.out_start != DEFERRED_OUT && other.out_start >= old_end_u32 {
                        other.out_start = other.out_start.saturating_sub(shift);
                        other.out_end = other.out_end.saturating_sub(shift);
                    }
                }
            }
            if let Some(frame) = self.obj_frames.last_mut() {
                frame.flags &= !EMIT_FLAG_OUT_IN_SORTED_ORDER;
            }
        }
        if let Some(slot) = self.emit_members.as_mut_slice().get_mut(abs) {
            slot.out_start = DEFERRED_OUT;
            slot.out_end = 0;
        }
        if let Some(frame) = self.obj_frames.last_mut() {
            let had_other_deferred = frame.deferred_count > 0;
            frame.deferred_count = frame.deferred_count.saturating_add(1);
            frame.pending_erased_len = if had_other_deferred {
                u32::try_from(old_len).unwrap_or(u32::MAX)
            } else {
                0
            };
        }
        true
    }

    /// Emits or defers an object member whose key has already been parsed and
    /// accounted for in `self.active_min`.
    fn begin_parsed_member(
        &mut self,
        key_pos: usize,
        val_pos: usize,
        key_hash: u64,
        dup_rel: Option<usize>,
        i: &mut usize,
    ) -> Result<BeginEmit, Error> {
        let key_start = to_u32(key_pos)?;
        let val_start = to_u32(val_pos)?;
        let Some(frame_copy) = self.obj_frames.as_slice().last().copied() else {
            return Err(syntax("internal: missing emit object frame"));
        };
        let mem_start = frame_copy.mem_start as usize;

        if let Some(rel) = dup_rel {
            if !self.erase_emitted_member(mem_start, rel) {
                return Ok(BeginEmit::NeedPieceTable);
            }
        } else if let Some(frame) = self.obj_frames.last_mut() {
            frame.pending_erased_len = 0;
        }

        let member_out_start = self.out.len();
        let wrote_key = try_write_canonical_str(self.raw, key_pos, self.out, self.out_limit)?
            .is_some()
            && self.out.len() < self.out_limit;

        if !wrote_key {
            self.out.truncate(member_out_start);
            *i = skip_valid_value(self.raw, val_pos);
            if let Some(rel) = dup_rel {
                if let Some(slot) = self.emit_members.as_mut_slice().get_mut(mem_start + rel) {
                    slot.key_start = key_start;
                    slot.val_start = val_start;
                }
                if let Some(frame) = self.obj_frames.last_mut() {
                    if frame.pending_erased_len > 0 {
                        frame.flags |= EMIT_FLAG_SHRANK_DUP;
                    }
                    frame.pending_erased_len = 0;
                }
            } else {
                if let Some(frame) = self.obj_frames.last_mut() {
                    frame.flags &= !EMIT_FLAG_OUT_IN_SORTED_ORDER;
                    frame.deferred_count = frame.deferred_count.saturating_add(1);
                }
                self.push_member_and_index(
                    mem_start,
                    EmitMember {
                        key_hash,
                        key_start,
                        val_start,
                        out_start: DEFERRED_OUT,
                        out_end: 0,
                    },
                )?;
            }
            return Ok(BeginEmit::Deferred);
        }

        self.out.push(b':');
        if let Some(frame) = self.obj_frames.last_mut() {
            frame.pending_key_hash = key_hash;
            frame.pending_out_start = to_u32(member_out_start)?;
            frame.pending_key_start = key_start;
            frame.pending_val_start = val_start;
            frame.pending_dup_rel = dup_rel
                .and_then(|r| u32::try_from(r).ok())
                .unwrap_or(EMPTY_KEY_SLOT);
        }
        *i = val_pos;
        Ok(BeginEmit::Value)
    }

    fn open_object(&mut self, next: usize, i: &mut usize) -> Result<Option<EmittedVal>, Error> {
        let (val_pos, key_canon_len, key_hash) = canonical_key_len_and_hash(self.raw, next)?;
        let first_min = 2_usize.saturating_add(key_canon_len).saturating_add(2);
        let replaced = self.stack.last_is_obj() == Some(true);
        let next_active = self
            .active_min
            .saturating_add(first_min.saturating_sub(usize::from(replaced)));
        if next_active > self.exact_len || self.out.len() >= self.out_limit {
            *i = skip_valid_obj_member_and_rest(self.raw, val_pos);
            return Ok(Some(EmittedVal::OverBudget));
        }
        let out_open = to_u32(self.out.len())?;
        let mem_start = to_u32(self.emit_members.len())?;
        self.out.push(b'{');
        self.obj_frames.push(EmitObjFrame {
            pending_key_hash: 0,
            min_bytes: to_u32(first_min)?,
            mem_start,
            out_open,
            pending_out_start: out_open + 1,
            pending_key_start: 0,
            pending_val_start: 0,
            pending_dup_rel: EMPTY_KEY_SLOT,
            pending_erased_len: 0,
            deferred_count: 0,
            flags: EMIT_FLAG_OUT_IN_SORTED_ORDER
                | if replaced {
                    EMIT_FLAG_REPLACED_PLACEHOLDER
                } else {
                    0
                },
        })?;
        if !self.stack.push(true) {
            return Err(syntax("exceeded max depth"));
        }
        self.active_min = next_active;
        match self.begin_parsed_member(next, val_pos, key_hash, None, i)? {
            BeginEmit::Value => Ok(None),
            BeginEmit::Deferred => Ok(Some(EmittedVal::AlreadyHandled)),
            BeginEmit::NeedPieceTable => Err(syntax("internal: unexpected first-member erase")),
        }
    }

    fn open_array(&mut self, next: usize, i: &mut usize) -> Result<Option<EmittedVal>, Error> {
        let prev_is_obj = self.stack.last_is_obj() == Some(true);
        let prev_is_arr = self.stack.last_is_obj() == Some(false);
        let net_add = if prev_is_obj { 1 } else { 2 };
        let next_active = self.active_min.saturating_add(net_add);
        if next_active > self.exact_len || self.out.len() >= self.out_limit {
            *i = skip_valid_value(self.raw, *i);
            return Ok(Some(EmittedVal::OverBudget));
        }
        if prev_is_arr {
            let Some(chain) = self.arr_chains.last_mut() else {
                return Err(syntax("internal: missing emit array chain"));
            };
            chain.min_bytes = chain.min_bytes.saturating_add(2);
        } else {
            self.arr_chains.push(EmitArrChain {
                min_bytes: 2,
                replaced_placeholder: prev_is_obj,
            })?;
        }
        self.out.push(b'[');
        if !self.stack.push(false) {
            return Err(syntax("exceeded max depth"));
        }
        self.active_min = next_active;
        *i = next;
        Ok(None)
    }

    fn start_value(&mut self, i: &mut usize) -> Result<Option<EmittedVal>, Error> {
        let Some(&c) = self.raw.get(*i) else {
            return Err(syntax("unexpected end of JSON input"));
        };
        match c {
            b'{' => {
                let next = skip_ws(self.raw, *i + 1);
                if self.raw.get(next) == Some(&b'}') {
                    *i = next + 1;
                    if self.out.len().saturating_add(2) > self.out_limit {
                        return Ok(Some(EmittedVal::OverBudget));
                    }
                    self.out.extend_from_slice(b"{}");
                    return Ok(Some(EmittedVal::Ok(2)));
                }
                self.open_object(next, i)
            }
            b'[' => {
                let next = skip_ws(self.raw, *i + 1);
                if self.raw.get(next) == Some(&b']') {
                    *i = next + 1;
                    if self.out.len().saturating_add(2) > self.out_limit {
                        return Ok(Some(EmittedVal::OverBudget));
                    }
                    self.out.extend_from_slice(b"[]");
                    return Ok(Some(EmittedVal::Ok(2)));
                }
                self.open_array(next, i)
            }
            _ => {
                let before = self.out.len();
                match try_emit_scalar_token(self.raw, *i, c, self.out, self.out_limit)? {
                    Some(next_i) => {
                        let written = self.out.len().saturating_sub(before);
                        *i = next_i;
                        Ok(Some(EmittedVal::Ok(written)))
                    }
                    None => {
                        *i = skip_valid_value(self.raw, *i);
                        Ok(Some(EmittedVal::OverBudget))
                    }
                }
            }
        }
    }

    fn unwind_top_object(&mut self, obj_end: usize, i: &mut usize) -> Result<EmitStep, Error> {
        let Some(frame) = self.obj_frames.pop() else {
            return Err(syntax("internal: unbalanced emit object"));
        };
        self.stack.pop();
        if frame.has_key_index() {
            let _ = self.key_indexes.pop();
        }
        let contrib =
            (frame.min_bytes as usize).saturating_sub(usize::from(frame.replaced_placeholder()));
        self.active_min = self.active_min.saturating_sub(contrib);
        self.out.truncate(frame.out_open as usize);
        self.emit_members.truncate(frame.mem_start as usize);
        *i = obj_end;
        Ok(EmitStep::Closed(EmittedVal::OverBudget))
    }

    fn finalize_top_object(&mut self, obj_end: usize, i: &mut usize) -> Result<EmitStep, Error> {
        let Some(frame) = self.obj_frames.pop() else {
            return Err(syntax("internal: unbalanced emit object"));
        };
        self.stack.pop();
        if frame.has_key_index() {
            let _ = self.key_indexes.pop();
        }
        let contrib =
            (frame.min_bytes as usize).saturating_sub(usize::from(frame.replaced_placeholder()));
        self.active_min = self.active_min.saturating_sub(contrib);
        let mem_start = frame.mem_start as usize;
        if !frame.out_in_sorted_order() {
            if let Some(slice) = self.emit_members.as_mut_slice().get_mut(mem_start..) {
                if !permute_members_in_place(
                    self.raw,
                    self.out.as_mut_slice(),
                    slice,
                    frame.out_open as usize + 1,
                    &mut self.move_work,
                    self.move_budget,
                ) {
                    return Ok(EmitStep::NeedPieceTable);
                }
            }
        }
        if let Some(last) = self.out.last_mut() {
            debug_assert_eq!(*last, b',');
            *last = b'}';
        }
        let obj_len = self.out.len().saturating_sub(frame.out_open as usize);
        self.emit_members.truncate(mem_start);
        *i = obj_end;
        Ok(EmitStep::Closed(EmittedVal::Ok(obj_len)))
    }

    fn advance_replay(&mut self, i: &mut usize) -> Result<EmitStep, Error> {
        loop {
            let Some(frame_copy) = self.obj_frames.as_slice().last().copied() else {
                return Err(syntax("internal: missing replay object frame"));
            };
            let mem_start = frame_copy.mem_start as usize;
            let obj_end = frame_copy.pending_key_start as usize;
            let rel = frame_copy.pending_val_start as usize;
            let abs = mem_start + rel;

            let Some(&member) = self.emit_members.as_slice().get(abs) else {
                debug_assert_eq!(frame_copy.deferred_count, 0);
                return self.finalize_top_object(obj_end, i);
            };
            if let Some(frame) = self.obj_frames.last_mut() {
                frame.pending_val_start = frame.pending_val_start.saturating_add(1);
            }
            if member.out_start != DEFERRED_OUT {
                continue;
            }

            let member_out_start = self.out.len();
            let wrote_key = try_write_canonical_str(
                self.raw,
                member.key_start as usize,
                self.out,
                self.out_limit,
            )?
            .is_some()
                && self.out.len() < self.out_limit;

            if !wrote_key {
                self.out.truncate(member_out_start);
                self.move_work = self.move_work.saturating_add(1);
                if self.move_work > self.move_budget {
                    return Ok(EmitStep::NeedPieceTable);
                }
                if self.obj_frames.len() <= 1 {
                    return Err(syntax("internal: root exceeded exact canonical length"));
                }
                return self.unwind_top_object(obj_end, i);
            }
            self.out.push(b':');
            if let Some(frame) = self.obj_frames.last_mut() {
                frame.pending_out_start = to_u32(member_out_start)?;
                frame.pending_dup_rel = to_u32(rel)?;
            }
            *i = member.val_start as usize;
            return Ok(EmitStep::NextValue);
        }
    }

    fn finish_replaying_member(
        &mut self,
        val: EmittedVal,
        i: &mut usize,
    ) -> Result<EmitStep, Error> {
        let Some(frame_copy) = self.obj_frames.as_slice().last().copied() else {
            return Err(syntax("internal: missing replay object frame"));
        };
        let obj_end = frame_copy.pending_key_start as usize;
        let abs = frame_copy.mem_start as usize + frame_copy.pending_dup_rel as usize;
        let replayed = self
            .emit_members
            .as_slice()
            .get(abs)
            .map_or(1, |m| (*i).saturating_sub(m.val_start as usize).max(1));
        self.move_work = self.move_work.saturating_add(replayed);
        if self.move_work > self.move_budget {
            return Ok(EmitStep::NeedPieceTable);
        }
        if matches!(val, EmittedVal::Ok(_)) && self.out.len() < self.out_limit {
            self.out.push(b',');
            let out_end = to_u32(self.out.len())?;
            if let Some(slot) = self.emit_members.as_mut_slice().get_mut(abs) {
                slot.out_start = frame_copy.pending_out_start;
                slot.out_end = out_end;
            }
            if let Some(frame) = self.obj_frames.last_mut() {
                frame.deferred_count = frame.deferred_count.saturating_sub(1);
            }
            return self.advance_replay(i);
        }
        if self.obj_frames.len() <= 1 {
            return Err(syntax("internal: root exceeded exact canonical length"));
        }
        self.unwind_top_object(obj_end, i)
    }

    fn commit_pending_member(&mut self, val: EmittedVal) -> Result<(), Error> {
        let Some(frame_copy) = self.obj_frames.as_slice().last().copied() else {
            return Err(syntax("internal: missing emit object frame"));
        };
        let committed = matches!(val, EmittedVal::Ok(_)) && self.out.len() < self.out_limit;
        let (out_start, out_end) = if committed {
            self.out.push(b',');
            (frame_copy.pending_out_start, to_u32(self.out.len())?)
        } else {
            self.out.truncate(frame_copy.pending_out_start as usize);
            (DEFERRED_OUT, 0)
        };

        let mem_start = frame_copy.mem_start as usize;
        if frame_copy.pending_dup_rel != EMPTY_KEY_SLOT {
            let abs = mem_start + frame_copy.pending_dup_rel as usize;
            if let Some(slot) = self.emit_members.as_mut_slice().get_mut(abs) {
                slot.key_start = frame_copy.pending_key_start;
                slot.val_start = frame_copy.pending_val_start;
                slot.out_start = out_start;
                slot.out_end = out_end;
            }
            let new_len = if committed {
                out_end.saturating_sub(out_start)
            } else {
                0
            };
            if let Some(frame) = self.obj_frames.last_mut() {
                if frame_copy.pending_erased_len > 0 && new_len < frame_copy.pending_erased_len {
                    frame.flags |= EMIT_FLAG_SHRANK_DUP;
                }
                frame.pending_erased_len = 0;
                if committed {
                    frame.deferred_count = frame.deferred_count.saturating_sub(1);
                } else {
                    frame.flags &= !EMIT_FLAG_OUT_IN_SORTED_ORDER;
                }
            }
            return Ok(());
        }

        let mut keep_sorted = frame_copy.out_in_sorted_order() && committed;
        if keep_sorted {
            if let Some(prev) = self
                .emit_members
                .as_slice()
                .get(mem_start..)
                .and_then(<[EmitMember]>::last)
            {
                if cmp_decoded_json_str(
                    self.raw,
                    prev.key_start as usize,
                    frame_copy.pending_key_start as usize,
                ) != Ordering::Less
                {
                    keep_sorted = false;
                }
            }
        }
        if let Some(frame) = self.obj_frames.last_mut() {
            frame.pending_erased_len = 0;
            if !keep_sorted {
                frame.flags &= !EMIT_FLAG_OUT_IN_SORTED_ORDER;
            }
            if !committed {
                frame.deferred_count = frame.deferred_count.saturating_add(1);
            }
        }
        self.push_member_and_index(
            mem_start,
            EmitMember {
                key_hash: frame_copy.pending_key_hash,
                key_start: frame_copy.pending_key_start,
                val_start: frame_copy.pending_val_start,
                out_start,
                out_end,
            },
        )
    }

    fn step_obj_comma(&mut self, i: &mut usize) -> Result<EmitStep, Error> {
        let key_pos = skip_ws(self.raw, *i + 1);
        let (val_pos, key_canon_len, key_hash) = canonical_key_len_and_hash(self.raw, key_pos)?;
        let key_start = to_u32(key_pos)?;

        let Some(frame_copy) = self.obj_frames.as_slice().last().copied() else {
            return Err(syntax("internal: missing emit object frame"));
        };
        let mem_start = frame_copy.mem_start as usize;
        let members = self
            .emit_members
            .as_slice()
            .get(mem_start..)
            .unwrap_or_default();
        let key_index = frame_copy
            .has_key_index()
            .then(|| self.key_indexes.last())
            .flatten();
        let dup_rel = find_member_rel(self.raw, members, key_index, key_hash, key_start);

        if dup_rel.is_none() {
            let min_add = 1_usize.saturating_add(key_canon_len).saturating_add(2);
            let next_active = self.active_min.saturating_add(min_add);
            if next_active > self.exact_len {
                if self.obj_frames.len() <= 1 {
                    return Err(syntax("internal: root exceeded exact canonical length"));
                }
                let obj_end = skip_valid_obj_member_and_rest(self.raw, val_pos);
                return self.unwind_top_object(obj_end, i);
            }
            self.active_min = next_active;
            if let Some(frame) = self.obj_frames.last_mut() {
                frame.min_bytes = frame.min_bytes.saturating_add(to_u32(min_add)?);
            }
        }

        match self.begin_parsed_member(key_pos, val_pos, key_hash, dup_rel, i)? {
            BeginEmit::Value => Ok(EmitStep::NextValue),
            BeginEmit::Deferred => Ok(EmitStep::LoopSameObj),
            BeginEmit::NeedPieceTable => Ok(EmitStep::NeedPieceTable),
        }
    }

    fn step_obj(&mut self, val: EmittedVal, i: &mut usize) -> Result<EmitStep, Error> {
        let Some(frame_copy) = self.obj_frames.as_slice().last().copied() else {
            return Err(syntax("internal: missing emit object frame"));
        };
        if frame_copy.is_replaying() {
            return self.finish_replaying_member(val, i);
        }
        if val != EmittedVal::AlreadyHandled {
            self.commit_pending_member(val)?;
        }

        *i = skip_ws(self.raw, *i);
        match self.raw.get(*i) {
            Some(b',') => self.step_obj_comma(i),
            Some(b'}') => {
                let obj_end = *i + 1;
                let Some(updated) = self.obj_frames.as_slice().last().copied() else {
                    return Err(syntax("internal: missing emit object frame"));
                };
                if updated.deferred_count == 0 {
                    return self.finalize_top_object(obj_end, i);
                }
                if !updated.shrank_dup() && self.obj_frames.len() > 1 {
                    return self.unwind_top_object(obj_end, i);
                }
                let member_count = self
                    .emit_members
                    .len()
                    .saturating_sub(updated.mem_start as usize)
                    .max(1);
                self.move_work = self.move_work.saturating_add(member_count);
                if self.move_work > self.move_budget {
                    return Ok(EmitStep::NeedPieceTable);
                }
                if let Some(frame) = self.obj_frames.last_mut() {
                    frame.flags |= EMIT_FLAG_REPLAYING;
                    frame.flags &= !EMIT_FLAG_OUT_IN_SORTED_ORDER;
                    frame.pending_key_start = to_u32(obj_end)?;
                    frame.pending_val_start = 0;
                    frame.pending_dup_rel = EMPTY_KEY_SLOT;
                }
                self.advance_replay(i)
            }
            _ => Err(syntax("expected ',' or '}'")),
        }
    }

    fn bail_arr_chain(&mut self, i: &mut usize) -> Result<EmitStep, Error> {
        let mut arr_count = 0_usize;
        while self.stack.last_is_obj() == Some(false) {
            self.stack.pop();
            arr_count += 1;
        }
        if let Some(chain) = self.arr_chains.pop() {
            let contrib =
                (chain.min_bytes as usize).saturating_sub(usize::from(chain.replaced_placeholder));
            self.active_min = self.active_min.saturating_sub(contrib);
        }
        if self.obj_frames.len() == 0 {
            return Err(syntax(
                "internal: root array exceeded exact canonical length",
            ));
        }
        *i = skip_valid_after_arrs(self.raw, *i, arr_count);
        Ok(EmitStep::Closed(EmittedVal::OverBudget))
    }

    fn step_arr(&mut self, val: EmittedVal, i: &mut usize) -> Result<EmitStep, Error> {
        let EmittedVal::Ok(elem_len) = val else {
            return self.bail_arr_chain(i);
        };
        if elem_len > 0 {
            let next_active = self.active_min.saturating_add(elem_len);
            if next_active > self.exact_len {
                return self.bail_arr_chain(i);
            }
            if let Some(chain) = self.arr_chains.last_mut() {
                chain.min_bytes = chain.min_bytes.saturating_add(to_u32(elem_len)?);
            }
            self.active_min = next_active;
        }
        *i = skip_ws(self.raw, *i);
        match self.raw.get(*i) {
            Some(b',') => {
                let next_active = self.active_min.saturating_add(1);
                if next_active > self.exact_len || self.out.len() >= self.out_limit {
                    return self.bail_arr_chain(i);
                }
                if let Some(chain) = self.arr_chains.last_mut() {
                    chain.min_bytes = chain.min_bytes.saturating_add(1);
                }
                self.active_min = next_active;
                self.out.push(b',');
                *i = skip_ws(self.raw, *i + 1);
                Ok(EmitStep::NextValue)
            }
            Some(b']') => {
                if self.out.len() >= self.out_limit {
                    return self.bail_arr_chain(i);
                }
                self.out.push(b']');
                self.stack.pop();
                let closed_len = if self.stack.last_is_obj() == Some(false) {
                    0
                } else if let Some(chain) = self.arr_chains.pop() {
                    let contrib = (chain.min_bytes as usize)
                        .saturating_sub(usize::from(chain.replaced_placeholder));
                    self.active_min = self.active_min.saturating_sub(contrib);
                    chain.min_bytes as usize
                } else {
                    0
                };
                *i += 1;
                Ok(EmitStep::Closed(EmittedVal::Ok(closed_len)))
            }
            _ => Err(syntax("expected ',' or ']'")),
        }
    }
}

// ---------------------------------------------------------------------------
// O(N + sum(k log k)) zero-rotation piece-table fallback emitter for Pass 2.
// ---------------------------------------------------------------------------

const PIECE_NONE: u32 = u32::MAX;
const PIECE_DEFERRED: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct Piece {
    /// Byte offset in `arena` when `len != PIECE_DEFERRED`, or index into
    /// `deferred_slots` when `len == PIECE_DEFERRED`.
    start: u32,
    /// Byte length in `arena`, or [`PIECE_DEFERRED`] for an unresolved
    /// deferred member placeholder (`key:value`).
    len: u32,
    next: u32,
}

const _: () = assert!(core::mem::size_of::<Piece>() <= 12);

#[derive(Clone, Copy)]
struct DeferredSlot {
    key_start: u32,
    val_start: u32,
    /// Irreducible minimum canonical bytes (`key_canon_len + 2`).
    min_bytes: u32,
}

const _: () = assert!(core::mem::size_of::<DeferredSlot>() <= 12);

#[derive(Clone, Copy)]
struct PieceChain {
    head: u32,
    tail: u32,
    /// Total accounted bytes (`concrete_bytes + deferred_min_bytes`).
    bytes: u32,
}

const _: () = assert!(core::mem::size_of::<PieceChain>() <= 12);

impl PieceChain {
    const EMPTY: Self = Self {
        head: PIECE_NONE,
        tail: PIECE_NONE,
        bytes: 0,
    };

    #[inline]
    fn is_empty(self) -> bool {
        self.head == PIECE_NONE
    }
}

#[derive(Clone, Copy)]
struct PieceMember {
    key_hash: u64,
    key_start: u32,
    val_start: u32,
    val_raw_len: u32,
    min_bytes: u32,
    chain: PieceChain,
    /// Relative index in the owning frame's min-heap slice inside
    /// `PieceEmitter::evict_heap`, or [`PIECE_NONE`] when deferred/evicted.
    evict_pos: u32,
}

const _: () = assert!(core::mem::size_of::<PieceMember>() <= 40);

impl KeyedMember for PieceMember {
    #[inline]
    fn key_hash(&self) -> u64 {
        self.key_hash
    }

    #[inline]
    fn key_start(&self) -> u32 {
        self.key_start
    }
}

#[derive(Clone, Copy)]
struct PieceObjFrame {
    pending_key_hash: u64,
    prefix_chain: PieceChain,
    min_bytes: u32,
    mem_start: u32,
    pending_key_start: u32,
    pending_val_start: u32,
    pending_dup_rel: u32,
    pending_key_min_bytes: u32,
    pending_min_raw_len: u32,
    pending_exact_raw_len: u32,
    concrete_members: u32,
    evict_heap_start: u32,
    flags: u32,
}

const _: () = assert!(core::mem::size_of::<PieceObjFrame>() <= 64);

impl PieceObjFrame {
    #[inline]
    fn out_in_sorted_order(self) -> bool {
        self.flags & EMIT_FLAG_OUT_IN_SORTED_ORDER != 0
    }

    #[inline]
    fn has_key_index(self) -> bool {
        self.flags & EMIT_FLAG_HAS_KEY_INDEX != 0
    }

    #[inline]
    fn replaced_placeholder(self) -> bool {
        self.flags & EMIT_FLAG_REPLACED_PLACEHOLDER != 0
    }

    #[inline]
    fn has_deferred(self) -> bool {
        self.flags & EMIT_FLAG_HAS_DEFERRED != 0
    }

    #[inline]
    fn in_evict_list(self) -> bool {
        self.flags & EMIT_FLAG_IN_EVICT_LIST != 0
    }
}

#[derive(Clone, Copy)]
enum ScalarEmit {
    Written(usize, usize),
    OverBudget { next_i: usize, canon_len: usize },
}

#[derive(Clone, Copy)]
struct InlineResolveFrame {
    resume_pos: u32,
    prev_base_stack_depth: u32,
    prev_base_obj_frames: u32,
    saved_active_min: usize,
    prefix_chain: PieceChain,
    resolved_chain: PieceChain,
    pending_chain: PieceChain,
}

/// Skips one already-validated JSON value starting at `pos` and returns
/// `(val_end, min_canon_len)` where `min_canon_len` is the **exact** canonical
/// byte length for all scalars (`string`, `number`, `true`, `false`, `null`)
/// and the irreducible lower bound (`2`) for containers (`{...}`, `[...]`).
fn skip_valid_value_min_canon_len(raw: &[u8], pos: usize) -> Result<(usize, usize), Error> {
    let Some(&c) = raw.get(pos) else {
        return Err(syntax("unexpected end of JSON input"));
    };
    match c {
        b'"' => canonical_str_len(raw, pos),
        b't' | b'f' | b'n' => {
            let end = scan_literal(raw, pos).ok_or_else(|| syntax("invalid literal"))?;
            Ok((end, end.saturating_sub(pos)))
        }
        b'{' | b'[' => Ok((skip_valid_value(raw, pos), 2)),
        _ => {
            let end = scan_number(raw, pos).ok_or_else(|| syntax("invalid character"))?;
            let buf = canonical_number_buf(raw.get(pos..end).unwrap_or_default())?;
            Ok((end, buf.as_slice().len()))
        }
    }
}

#[inline]
fn fallible_push<T>(vec: &mut Vec<T>, item: T) -> Result<(), Error> {
    if vec.len() == vec.capacity() {
        vec.try_reserve(1).map_err(|e| oom(&e))?;
    }
    vec.push(item);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compact_piece_chain(
    arena: &[u8],
    old_pieces: &[Piece],
    old_deferred: &[DeferredSlot],
    out: &mut Vec<u8>,
    out_base: usize,
    new_pieces: &mut Vec<Piece>,
    new_deferred: &mut Vec<DeferredSlot>,
    chain: &mut PieceChain,
) -> Result<(), Error> {
    if chain.is_empty() {
        return Ok(());
    }
    let orig_bytes = chain.bytes;
    let mut compacted = PieceChain::EMPTY;
    let mut cur_concrete_start: Option<usize> = None;
    let mut idx = chain.head;

    while idx != PIECE_NONE {
        let Some(&p) = old_pieces.get(idx as usize) else {
            return Err(syntax("internal: invalid piece index"));
        };
        if p.len == PIECE_DEFERRED {
            if let Some(c_start) = cur_concrete_start.take() {
                let c_len = out.len().saturating_sub(out_base).saturating_sub(c_start);
                PieceEmitter::link_written_span(new_pieces, &mut compacted, c_start, c_len)?;
            }
            let Some(&slot) = old_deferred.get(p.start as usize) else {
                return Err(syntax("internal: invalid deferred slot index"));
            };
            PieceEmitter::link_deferred_piece(new_pieces, new_deferred, &mut compacted, slot)?;
        } else {
            if cur_concrete_start.is_none() {
                cur_concrete_start = Some(out.len().saturating_sub(out_base));
            }
            let start = p.start as usize;
            let end = start.saturating_add(p.len as usize);
            out.extend_from_slice(arena.get(start..end).unwrap_or_default());
        }
        idx = p.next;
    }

    if let Some(c_start) = cur_concrete_start {
        let c_len = out.len().saturating_sub(out_base).saturating_sub(c_start);
        PieceEmitter::link_written_span(new_pieces, &mut compacted, c_start, c_len)?;
    }

    debug_assert_eq!(compacted.bytes, orig_bytes);
    *chain = compacted;
    Ok(())
}

/// Zero-rotation, heavy-light piece-table emitter used when in-place slice
/// rotations, shifts, or deferred replays in [`GeneralEmitter`] exceed
/// `4 * max(raw.len(), exact_len)`.
///
/// Reordering `k` object members relinks `PieceChain` handles in O(k) without
/// copying any encoded bytes; concrete duplicate erasure is O(log k) worst
/// case for `k` concrete members in the frame (via indexed min-heap repair,
/// and O(1) for deferred members); inner objects NEVER
/// replay deferred members while outer ancestors are still open (instead
/// emitting [`PIECE_DEFERRED`] placeholders and using heavy-light open-member
/// eviction), so nested shrinking duplicates resolve in O(N log N) worst-case
/// time and O(exact_len) peak scratch memory without exponential `2^d` replay.
struct PieceEmitter<'a> {
    raw: &'a [u8],
    out: &'a mut Vec<u8>,
    out_base: usize,
    exact_len: usize,
    arena_cap: usize,
    pieces_cap: usize,
    live_bytes: usize,
    active_min: usize,
    base_stack_depth: usize,
    base_obj_frames: usize,
    last_over_budget_val_min: usize,
    cur_chain: PieceChain,
    resolved_chain: PieceChain,
    pending_chain: PieceChain,
    arena: Vec<u8>,
    pieces: Vec<Piece>,
    deferred_slots: Vec<DeferredSlot>,
    scratch_pieces: Vec<Piece>,
    scratch_deferred: Vec<DeferredSlot>,
    stack: DepthBitStack,
    obj_frames: Vec<PieceObjFrame>,
    arr_chains: Vec<EmitArrChain>,
    emit_members: Vec<PieceMember>,
    key_indexes: Vec<KeyIndex>,
    inline_resolves: Vec<InlineResolveFrame>,
    evictable_frames: Vec<u32>,
    evict_heap: Vec<u32>,
    evict_head: usize,
    evict_p1_cursor: usize,
    evict_live: usize,
    #[cfg(test)]
    evict_frame_visits: usize,
    #[cfg(test)]
    evict_member_visits: usize,
    #[cfg(test)]
    max_obj_frames: usize,
    #[cfg(test)]
    total_members_pushed: usize,
    #[cfg(test)]
    peak_evictable_frames_len: usize,
    #[cfg(test)]
    evict_compactions: usize,
}

impl<'a> PieceEmitter<'a> {
    fn new(raw: &'a [u8], out: &'a mut Vec<u8>, exact_len: usize) -> Result<Self, Error> {
        let out_base = out.len();
        let mut arena = Vec::new();
        arena.try_reserve_exact(exact_len).map_err(|e| oom(&e))?;
        Ok(Self {
            raw,
            out,
            out_base,
            exact_len,
            arena_cap: exact_len.saturating_mul(2).max(64),
            pieces_cap: exact_len.saturating_mul(2).max(128),
            live_bytes: 0,
            active_min: 0,
            base_stack_depth: 0,
            base_obj_frames: 0,
            last_over_budget_val_min: 1,
            cur_chain: PieceChain::EMPTY,
            resolved_chain: PieceChain::EMPTY,
            pending_chain: PieceChain::EMPTY,
            arena,
            pieces: Vec::new(),
            deferred_slots: Vec::new(),
            scratch_pieces: Vec::new(),
            scratch_deferred: Vec::new(),
            stack: DepthBitStack::new(),
            obj_frames: Vec::new(),
            arr_chains: Vec::new(),
            emit_members: Vec::new(),
            key_indexes: Vec::new(),
            inline_resolves: Vec::new(),
            evictable_frames: Vec::new(),
            evict_heap: Vec::new(),
            evict_head: 0,
            evict_p1_cursor: 0,
            evict_live: 0,
            #[cfg(test)]
            evict_frame_visits: 0,
            #[cfg(test)]
            evict_member_visits: 0,
            #[cfg(test)]
            max_obj_frames: 0,
            #[cfg(test)]
            total_members_pushed: 0,
            #[cfg(test)]
            peak_evictable_frames_len: 0,
            #[cfg(test)]
            evict_compactions: 0,
        })
    }

    #[inline]
    fn cur_parent_is_obj(&self) -> Option<bool> {
        if self.stack.len <= self.base_stack_depth {
            None
        } else {
            self.stack.last_is_obj()
        }
    }

    #[inline]
    fn clamped_member_min_bytes(&self, key_prefix_bytes: usize, val_min_bytes: usize) -> u32 {
        let cap = self.exact_len.saturating_add(1).min(u32::MAX as usize);
        let total = key_prefix_bytes.saturating_add(val_min_bytes).min(cap);
        u32::try_from(total).unwrap_or(u32::MAX)
    }

    fn trim_evictable_tail(&mut self) {
        while self.evictable_frames.len() > self.evict_head {
            if self.evictable_frames.last() == Some(&PIECE_NONE) {
                self.evictable_frames.pop();
            } else {
                break;
            }
        }
        if self.evict_live == 0 || self.evict_head >= self.evictable_frames.len() {
            self.evictable_frames.clear();
            self.evict_head = 0;
            self.evict_p1_cursor = 0;
            self.evict_live = 0;
        } else {
            self.evict_p1_cursor = self
                .evict_p1_cursor
                .min(self.evictable_frames.len())
                .max(self.evict_head);
        }
    }

    fn compact_evictable_frames(&mut self) {
        if self.evict_live == 0 || self.evict_head >= self.evictable_frames.len() {
            self.evictable_frames.clear();
            self.evict_head = 0;
            self.evict_p1_cursor = 0;
            self.evict_live = 0;
            return;
        }
        let head = self.evict_head;
        let len = self.evictable_frames.len();
        let old_p1 = self.evict_p1_cursor.clamp(head, len);
        let mut write = 0_usize;
        let mut new_p1 = 0_usize;
        let mut p1_set = false;
        for read in head..len {
            if !p1_set && read >= old_p1 {
                new_p1 = write;
                p1_set = true;
            }
            let Some(&entry) = self.evictable_frames.get(read) else {
                break;
            };
            if entry != PIECE_NONE {
                if write != read {
                    if let Some(dst) = self.evictable_frames.get_mut(write) {
                        *dst = entry;
                    }
                }
                write += 1;
            }
        }
        if !p1_set {
            new_p1 = write;
        }
        self.evictable_frames.truncate(write);
        self.evict_head = 0;
        self.evict_p1_cursor = new_p1;
        debug_assert_eq!(self.evict_live, write);
        self.evict_live = write;
        #[cfg(test)]
        {
            self.evict_compactions = self.evict_compactions.saturating_add(1);
        }
    }

    fn push_evictable_frame(&mut self, f_idx: usize) -> Result<(), Error> {
        self.trim_evictable_tail();
        self.maybe_compact_evictable_frames();
        let Some(frame) = self.obj_frames.get(f_idx) else {
            return Ok(());
        };
        if frame.in_evict_list() {
            return Ok(());
        }
        fallible_push(&mut self.evictable_frames, to_u32(f_idx)?)?;
        if let Some(frame) = self.obj_frames.get_mut(f_idx) {
            frame.flags |= EMIT_FLAG_IN_EVICT_LIST;
        }
        self.evict_live = self.evict_live.saturating_add(1);
        debug_assert!(self.evictable_frames.len() <= self.obj_frames.len());
        #[cfg(test)]
        {
            if self.evictable_frames.len() > self.peak_evictable_frames_len {
                self.peak_evictable_frames_len = self.evictable_frames.len();
            }
        }
        Ok(())
    }

    fn pop_evictable_frame(&mut self, popped_idx: usize) {
        while self.evictable_frames.len() > self.evict_head {
            let Some(&last) = self.evictable_frames.last() else {
                break;
            };
            if last == PIECE_NONE {
                self.evictable_frames.pop();
            } else if (last as usize) >= popped_idx {
                self.evictable_frames.pop();
                self.evict_live = self.evict_live.saturating_sub(1);
            } else {
                break;
            }
        }
        self.trim_evictable_tail();
        self.maybe_compact_evictable_frames();
    }

    fn remove_evictable_at(&mut self, pos: usize, f_idx: usize) {
        if let Some(frame) = self.obj_frames.get_mut(f_idx) {
            frame.flags &= !EMIT_FLAG_IN_EVICT_LIST;
        }
        if let Some(slot) = self.evictable_frames.get_mut(pos) {
            if *slot != PIECE_NONE {
                *slot = PIECE_NONE;
                self.evict_live = self.evict_live.saturating_sub(1);
            }
        }
        while let Some(&entry) = self.evictable_frames.get(self.evict_head) {
            if entry == PIECE_NONE {
                self.evict_head += 1;
            } else {
                break;
            }
        }
        self.trim_evictable_tail();
    }

    fn maybe_compact_evictable_frames(&mut self) {
        if self.evict_live == 0 || self.evict_head >= self.evictable_frames.len() {
            self.evictable_frames.clear();
            self.evict_head = 0;
            self.evict_p1_cursor = 0;
            self.evict_live = 0;
        } else if self.evictable_frames.len() > self.evict_live.saturating_mul(2) {
            self.compact_evictable_frames();
        }
    }

    #[inline]
    fn discard_cur_chain(&mut self) {
        self.live_bytes = self
            .live_bytes
            .saturating_sub(self.cur_chain.bytes as usize);
        self.cur_chain = PieceChain::EMPTY;
    }

    fn compact_arena(&mut self) -> Result<(), Error> {
        let out_base = self.out_base;
        self.scratch_pieces.clear();
        self.scratch_deferred.clear();

        compact_piece_chain(
            &self.arena,
            &self.pieces,
            &self.deferred_slots,
            self.out,
            out_base,
            &mut self.scratch_pieces,
            &mut self.scratch_deferred,
            &mut self.cur_chain,
        )?;
        compact_piece_chain(
            &self.arena,
            &self.pieces,
            &self.deferred_slots,
            self.out,
            out_base,
            &mut self.scratch_pieces,
            &mut self.scratch_deferred,
            &mut self.resolved_chain,
        )?;
        compact_piece_chain(
            &self.arena,
            &self.pieces,
            &self.deferred_slots,
            self.out,
            out_base,
            &mut self.scratch_pieces,
            &mut self.scratch_deferred,
            &mut self.pending_chain,
        )?;
        for frame in &mut self.obj_frames {
            compact_piece_chain(
                &self.arena,
                &self.pieces,
                &self.deferred_slots,
                self.out,
                out_base,
                &mut self.scratch_pieces,
                &mut self.scratch_deferred,
                &mut frame.prefix_chain,
            )?;
        }
        for member in &mut self.emit_members {
            compact_piece_chain(
                &self.arena,
                &self.pieces,
                &self.deferred_slots,
                self.out,
                out_base,
                &mut self.scratch_pieces,
                &mut self.scratch_deferred,
                &mut member.chain,
            )?;
        }
        for rf in &mut self.inline_resolves {
            compact_piece_chain(
                &self.arena,
                &self.pieces,
                &self.deferred_slots,
                self.out,
                out_base,
                &mut self.scratch_pieces,
                &mut self.scratch_deferred,
                &mut rf.prefix_chain,
            )?;
            compact_piece_chain(
                &self.arena,
                &self.pieces,
                &self.deferred_slots,
                self.out,
                out_base,
                &mut self.scratch_pieces,
                &mut self.scratch_deferred,
                &mut rf.resolved_chain,
            )?;
            compact_piece_chain(
                &self.arena,
                &self.pieces,
                &self.deferred_slots,
                self.out,
                out_base,
                &mut self.scratch_pieces,
                &mut self.scratch_deferred,
                &mut rf.pending_chain,
            )?;
        }

        let compacted = self.out.get(out_base..).unwrap_or_default();
        debug_assert!(compacted.len() <= self.live_bytes);
        self.arena.clear();
        self.arena.extend_from_slice(compacted);
        self.out.truncate(out_base);
        core::mem::swap(&mut self.pieces, &mut self.scratch_pieces);
        core::mem::swap(&mut self.deferred_slots, &mut self.scratch_deferred);
        Ok(())
    }

    fn ensure_write_room(&mut self, need_pieces: usize) -> Result<(), Error> {
        let rem = self.exact_len.saturating_sub(self.live_bytes);
        if self.arena.len().saturating_add(rem) > self.arena_cap
            || self.pieces.len().saturating_add(need_pieces) > self.pieces_cap
        {
            self.compact_arena()?;
        }
        let need_arena = self
            .exact_len
            .saturating_sub(self.live_bytes)
            .min(self.arena_cap.saturating_sub(self.arena.len()));
        if self.arena.capacity().saturating_sub(self.arena.len()) < need_arena {
            self.arena.try_reserve(need_arena).map_err(|e| oom(&e))?;
        }
        if self.pieces.capacity().saturating_sub(self.pieces.len()) < need_pieces {
            self.pieces.try_reserve(need_pieces).map_err(|e| oom(&e))?;
        }
        Ok(())
    }

    fn link_written_span(
        pieces: &mut Vec<Piece>,
        chain: &mut PieceChain,
        start: usize,
        len: usize,
    ) -> Result<(), Error> {
        if len == 0 {
            return Ok(());
        }
        let start_u32 = to_u32(start)?;
        let len_u32 = to_u32(len)?;
        chain.bytes = chain.bytes.saturating_add(len_u32);
        if chain.tail != PIECE_NONE {
            if let Some(tail_p) = pieces.get_mut(chain.tail as usize) {
                if tail_p.len != PIECE_DEFERRED
                    && tail_p.start.saturating_add(tail_p.len) == start_u32
                {
                    tail_p.len = tail_p.len.saturating_add(len_u32);
                    return Ok(());
                }
            }
        }
        let idx = to_u32(pieces.len())?;
        fallible_push(
            pieces,
            Piece {
                start: start_u32,
                len: len_u32,
                next: PIECE_NONE,
            },
        )?;
        if chain.head == PIECE_NONE {
            chain.head = idx;
            chain.tail = idx;
        } else {
            if let Some(tail_p) = pieces.get_mut(chain.tail as usize) {
                tail_p.next = idx;
            }
            chain.tail = idx;
        }
        Ok(())
    }

    fn link_deferred_piece(
        pieces: &mut Vec<Piece>,
        deferred_slots: &mut Vec<DeferredSlot>,
        chain: &mut PieceChain,
        slot: DeferredSlot,
    ) -> Result<(), Error> {
        let slot_idx = to_u32(deferred_slots.len())?;
        fallible_push(deferred_slots, slot)?;
        let piece_idx = to_u32(pieces.len())?;
        fallible_push(
            pieces,
            Piece {
                start: slot_idx,
                len: PIECE_DEFERRED,
                next: PIECE_NONE,
            },
        )?;
        chain.bytes = chain.bytes.saturating_add(slot.min_bytes);
        if chain.head == PIECE_NONE {
            chain.head = piece_idx;
            chain.tail = piece_idx;
        } else {
            if let Some(tail_p) = pieces.get_mut(chain.tail as usize) {
                tail_p.next = piece_idx;
            }
            chain.tail = piece_idx;
        }
        Ok(())
    }

    fn concat_chains(pieces: &mut [Piece], dst: &mut PieceChain, src: PieceChain) {
        if src.is_empty() {
            return;
        }
        if dst.is_empty() {
            *dst = src;
            return;
        }
        if let Some(tail_p) = pieces.get_mut(dst.tail as usize) {
            tail_p.next = src.head;
        }
        dst.tail = src.tail;
        dst.bytes = dst.bytes.saturating_add(src.bytes);
    }

    fn evict_heap_sift_up(&mut self, mem_start: usize, heap_start: usize, mut pos: usize) {
        let Some(&rel) = self.evict_heap.get(heap_start.saturating_add(pos)) else {
            return;
        };
        let Some(key_len) = self
            .emit_members
            .get(mem_start.saturating_add(rel as usize))
            .map(|m| m.val_raw_len)
        else {
            return;
        };
        while pos > 0 {
            let parent = (pos - 1) >> 1;
            let Some(&p_rel) = self.evict_heap.get(heap_start.saturating_add(parent)) else {
                break;
            };
            let Some(p_len) = self
                .emit_members
                .get(mem_start.saturating_add(p_rel as usize))
                .map(|m| m.val_raw_len)
            else {
                break;
            };
            if p_len <= key_len {
                break;
            }
            if let Some(slot) = self.evict_heap.get_mut(heap_start.saturating_add(pos)) {
                *slot = p_rel;
            }
            if let Some(pm) = self
                .emit_members
                .get_mut(mem_start.saturating_add(p_rel as usize))
            {
                pm.evict_pos = u32::try_from(pos).unwrap_or(u32::MAX);
            }
            pos = parent;
        }
        if let Some(slot) = self.evict_heap.get_mut(heap_start.saturating_add(pos)) {
            *slot = rel;
        }
        if let Some(m) = self
            .emit_members
            .get_mut(mem_start.saturating_add(rel as usize))
        {
            m.evict_pos = u32::try_from(pos).unwrap_or(u32::MAX);
        }
    }

    fn evict_heap_sift_down(
        &mut self,
        mem_start: usize,
        heap_start: usize,
        heap_len: usize,
        mut pos: usize,
    ) {
        let Some(&rel) = self.evict_heap.get(heap_start.saturating_add(pos)) else {
            return;
        };
        let Some(key_len) = self
            .emit_members
            .get(mem_start.saturating_add(rel as usize))
            .map(|m| m.val_raw_len)
        else {
            return;
        };
        loop {
            let left = (pos << 1).saturating_add(1);
            if left >= heap_len {
                break;
            }
            let Some(&l_rel) = self.evict_heap.get(heap_start.saturating_add(left)) else {
                break;
            };
            let Some(mut best_len) = self
                .emit_members
                .get(mem_start.saturating_add(l_rel as usize))
                .map(|m| m.val_raw_len)
            else {
                break;
            };
            let mut best = left;
            let mut best_rel = l_rel;
            let right = left.saturating_add(1);
            if right < heap_len {
                if let Some(&r_rel) = self.evict_heap.get(heap_start.saturating_add(right)) {
                    if let Some(r_len) = self
                        .emit_members
                        .get(mem_start.saturating_add(r_rel as usize))
                        .map(|m| m.val_raw_len)
                    {
                        if r_len < best_len {
                            best = right;
                            best_rel = r_rel;
                            best_len = r_len;
                        }
                    }
                }
            }
            if key_len <= best_len {
                break;
            }
            if let Some(slot) = self.evict_heap.get_mut(heap_start.saturating_add(pos)) {
                *slot = best_rel;
            }
            if let Some(bm) = self
                .emit_members
                .get_mut(mem_start.saturating_add(best_rel as usize))
            {
                bm.evict_pos = u32::try_from(pos).unwrap_or(u32::MAX);
            }
            pos = best;
        }
        if let Some(slot) = self.evict_heap.get_mut(heap_start.saturating_add(pos)) {
            *slot = rel;
        }
        if let Some(m) = self
            .emit_members
            .get_mut(mem_start.saturating_add(rel as usize))
        {
            m.evict_pos = u32::try_from(pos).unwrap_or(u32::MAX);
        }
    }

    fn evict_heap_insert_top(&mut self, rel: usize) -> Result<(), Error> {
        let Some(&frame) = self.obj_frames.last() else {
            return Err(syntax("internal: missing piece object frame"));
        };
        let mem_start = frame.mem_start as usize;
        let heap_start = frame.evict_heap_start as usize;
        let old_len = frame.concrete_members as usize;
        self.evict_heap.truncate(heap_start.saturating_add(old_len));
        let rel_u32 = to_u32(rel)?;
        let pos_u32 = to_u32(old_len)?;
        fallible_push(&mut self.evict_heap, rel_u32)?;
        if let Some(m) = self.emit_members.get_mut(mem_start.saturating_add(rel)) {
            m.evict_pos = pos_u32;
        }
        if let Some(f_mut) = self.obj_frames.last_mut() {
            f_mut.concrete_members = f_mut.concrete_members.saturating_add(1);
        }
        self.evict_heap_sift_up(mem_start, heap_start, old_len);
        Ok(())
    }

    fn evict_heap_remove(&mut self, f_idx: usize, pos: usize) -> Option<usize> {
        let frame = *self.obj_frames.get(f_idx)?;
        let heap_len = frame.concrete_members as usize;
        if pos >= heap_len {
            return None;
        }
        let mem_start = frame.mem_start as usize;
        let heap_start = frame.evict_heap_start as usize;
        let removed_rel = *self.evict_heap.get(heap_start.saturating_add(pos))? as usize;
        let new_len = heap_len - 1;
        if let Some(m) = self
            .emit_members
            .get_mut(mem_start.saturating_add(removed_rel))
        {
            m.evict_pos = PIECE_NONE;
        }
        if let Some(f_mut) = self.obj_frames.get_mut(f_idx) {
            f_mut.concrete_members = u32::try_from(new_len).unwrap_or(u32::MAX);
        }
        if pos < new_len {
            if let Some(&last_rel) = self.evict_heap.get(heap_start.saturating_add(new_len)) {
                if let Some(slot) = self.evict_heap.get_mut(heap_start.saturating_add(pos)) {
                    *slot = last_rel;
                }
                if let Some(lm) = self
                    .emit_members
                    .get_mut(mem_start.saturating_add(last_rel as usize))
                {
                    lm.evict_pos = u32::try_from(pos).unwrap_or(u32::MAX);
                }
                let moved_len = self
                    .emit_members
                    .get(mem_start.saturating_add(last_rel as usize))
                    .map_or(u32::MAX, |m| m.val_raw_len);
                let needs_up = pos > 0
                    && self
                        .evict_heap
                        .get(heap_start.saturating_add((pos - 1) >> 1))
                        .and_then(|&p_rel| {
                            self.emit_members
                                .get(mem_start.saturating_add(p_rel as usize))
                        })
                        .is_some_and(|pm| moved_len < pm.val_raw_len);
                if needs_up {
                    self.evict_heap_sift_up(mem_start, heap_start, pos);
                } else {
                    self.evict_heap_sift_down(mem_start, heap_start, new_len, pos);
                }
            }
        }
        if f_idx.saturating_add(1) == self.obj_frames.len() {
            self.evict_heap.truncate(heap_start.saturating_add(new_len));
        }
        Some(removed_rel)
    }

    fn try_make_room_zero_probe(&mut self, need: usize, cur_pos: usize, frame_count: usize) {
        let mut pos = self.evict_p1_cursor.max(self.evict_head);
        while pos < self.evictable_frames.len() {
            let Some(&entry) = self.evictable_frames.get(pos) else {
                break;
            };
            if entry == PIECE_NONE {
                pos = pos.saturating_add(1).max(self.evict_head);
                self.evict_p1_cursor = pos.min(self.evictable_frames.len());
                continue;
            }
            let f_idx = entry as usize;
            if f_idx >= frame_count {
                break;
            }
            let Some(&frame) = self.obj_frames.get(f_idx) else {
                break;
            };
            if frame.concrete_members == 0 {
                self.remove_evictable_at(pos, f_idx);
                pos = pos.saturating_add(1).max(self.evict_head);
                self.evict_p1_cursor = pos.min(self.evictable_frames.len());
                continue;
            }
            #[cfg(test)]
            {
                self.evict_frame_visits = self.evict_frame_visits.saturating_add(1);
            }
            let scanned = cur_pos.saturating_sub(frame.pending_val_start as usize);
            let known_min = (frame.pending_min_raw_len as usize).max(scanned);
            let mem_start = frame.mem_start as usize;
            let heap_start = frame.evict_heap_start as usize;
            let mut evicted_any = false;

            if known_min > 1 {
                while self
                    .obj_frames
                    .get(f_idx)
                    .is_some_and(|f| f.concrete_members > 0)
                {
                    let Some(&min_rel) = self.evict_heap.get(heap_start) else {
                        break;
                    };
                    #[cfg(test)]
                    {
                        self.evict_member_visits = self.evict_member_visits.saturating_add(1);
                    }
                    let Some((m_raw, m_bytes)) = self
                        .emit_members
                        .get(mem_start.saturating_add(min_rel as usize))
                        .map(|m| (m.val_raw_len as usize, m.chain.bytes as usize))
                    else {
                        break;
                    };
                    if m_raw < known_min {
                        let _ = self.evict_heap_remove(f_idx, 0);
                        if let Some(m) = self
                            .emit_members
                            .get_mut(mem_start.saturating_add(min_rel as usize))
                        {
                            m.chain = PieceChain::EMPTY;
                        }
                        self.live_bytes = self.live_bytes.saturating_sub(m_bytes);
                        evicted_any = true;
                        if self.live_bytes.saturating_add(need) <= self.exact_len {
                            break;
                        }
                    } else {
                        break;
                    }
                }
            }
            let concrete_left = self.obj_frames.get(f_idx).map_or(0, |f| f.concrete_members);
            if let Some(f_mut) = self.obj_frames.get_mut(f_idx) {
                f_mut.pending_min_raw_len = u32::try_from(known_min).unwrap_or(u32::MAX);
                if evicted_any {
                    f_mut.flags &= !EMIT_FLAG_OUT_IN_SORTED_ORDER;
                }
            }
            if concrete_left == 0 {
                self.remove_evictable_at(pos, f_idx);
            }
            if self.live_bytes.saturating_add(need) <= self.exact_len {
                self.evict_p1_cursor = if concrete_left == 0 {
                    pos.saturating_add(1)
                        .max(self.evict_head)
                        .min(self.evictable_frames.len())
                } else {
                    pos.max(self.evict_head).min(self.evictable_frames.len())
                };
                return;
            }
            pos = pos.saturating_add(1).max(self.evict_head);
            self.evict_p1_cursor = pos.min(self.evictable_frames.len());
        }
    }

    fn try_make_room_bounded_probe(&mut self, need: usize, cur_pos: usize, frame_count: usize) {
        let mut pos = self.evict_head;
        while pos < self.evictable_frames.len() {
            let Some(&entry) = self.evictable_frames.get(pos) else {
                break;
            };
            if entry == PIECE_NONE {
                pos += 1;
                if self.evict_head < pos {
                    self.evict_head = pos;
                }
                if self.evict_p1_cursor < self.evict_head {
                    self.evict_p1_cursor = self.evict_head;
                }
                continue;
            }
            let f_idx = entry as usize;
            if f_idx >= frame_count {
                break;
            }
            let Some(frame) = self.obj_frames.get(f_idx).copied() else {
                break;
            };
            if frame.concrete_members == 0 {
                self.remove_evictable_at(pos, f_idx);
                pos = pos.saturating_add(1).max(self.evict_head);
                continue;
            }
            #[cfg(test)]
            {
                self.evict_frame_visits = self.evict_frame_visits.saturating_add(1);
            }
            let mem_start = frame.mem_start as usize;
            let heap_start = frame.evict_heap_start as usize;
            let scanned = cur_pos.saturating_sub(frame.pending_val_start as usize);
            let mut known_min = (frame.pending_min_raw_len as usize).max(scanned);
            let mut exact_len_opt = (frame.pending_exact_raw_len != PIECE_NONE)
                .then_some(frame.pending_exact_raw_len as usize);
            let mut evicted_any = false;
            let mut exhausted = false;

            while self
                .obj_frames
                .get(f_idx)
                .is_some_and(|f| f.concrete_members > 0)
            {
                let Some(&min_rel) = self.evict_heap.get(heap_start) else {
                    exhausted = true;
                    break;
                };
                #[cfg(test)]
                {
                    self.evict_member_visits = self.evict_member_visits.saturating_add(1);
                }
                let Some((m_raw, m_bytes)) = self
                    .emit_members
                    .get(mem_start.saturating_add(min_rel as usize))
                    .map(|m| (m.val_raw_len as usize, m.chain.bytes as usize))
                else {
                    exhausted = true;
                    break;
                };
                let can_evict = if m_raw < known_min {
                    true
                } else if let Some(exact_pending) = exact_len_opt {
                    exact_pending > m_raw
                } else {
                    match probe_valid_value_len(self.raw, frame.pending_val_start as usize, m_raw) {
                        Err(()) => {
                            known_min = m_raw.saturating_add(1);
                            true
                        }
                        Ok(exact_pending) => {
                            exact_len_opt = Some(exact_pending);
                            known_min = known_min.max(exact_pending);
                            false
                        }
                    }
                };
                if can_evict {
                    let _ = self.evict_heap_remove(f_idx, 0);
                    if let Some(m) = self
                        .emit_members
                        .get_mut(mem_start.saturating_add(min_rel as usize))
                    {
                        m.chain = PieceChain::EMPTY;
                    }
                    self.live_bytes = self.live_bytes.saturating_sub(m_bytes);
                    evicted_any = true;
                    if self.live_bytes.saturating_add(need) <= self.exact_len {
                        break;
                    }
                } else {
                    // Min-heap property: all remaining concrete members in this
                    // frame have `val_raw_len >= m_raw >= exact_pending`, so
                    // none can be evicted for this pending value.
                    exhausted = true;
                    break;
                }
            }
            let concrete_left = self.obj_frames.get(f_idx).map_or(0, |f| f.concrete_members);
            if concrete_left == 0 {
                exhausted = true;
            }
            if let Some(f_mut) = self.obj_frames.get_mut(f_idx) {
                f_mut.pending_min_raw_len = u32::try_from(known_min).unwrap_or(u32::MAX);
                if let Some(ep) = exact_len_opt {
                    f_mut.pending_exact_raw_len = u32::try_from(ep).unwrap_or(u32::MAX);
                }
                if evicted_any {
                    f_mut.flags &= !EMIT_FLAG_OUT_IN_SORTED_ORDER;
                }
            }
            if exhausted {
                self.remove_evictable_at(pos, f_idx);
            }
            if self.live_bytes.saturating_add(need) <= self.exact_len {
                return;
            }
            pos = pos.saturating_add(1).max(self.evict_head);
        }
    }

    /// Heavy-light open-member eviction: frees concrete bytes held by
    /// completed members in open frames whose raw input span is strictly
    /// smaller than that frame's currently active pending value, guaranteeing
    /// that each evicted byte sits inside a subtree at most half the size of
    /// its enclosing container (O(N log N) total work across all rounds).
    ///
    /// Uses `evictable_frames` + `evict_head` + `evict_p1_cursor` and a flat
    /// stack-aligned per-frame indexed min-heap (`evict_heap`, ordered by
    /// `val_raw_len`) so already-evicted or exhausted frames and non-evictable
    /// concrete members are skipped in O(1) member visits per frame probe.
    fn try_make_room(
        &mut self,
        need: usize,
        cur_pos: usize,
        max_frames: usize,
    ) -> Result<bool, Error> {
        if self.live_bytes.saturating_add(need) <= self.exact_len {
            return Ok(true);
        }
        let frame_count = max_frames.min(self.obj_frames.len());
        if frame_count == 0 || self.evict_head >= self.evictable_frames.len() {
            return Ok(false);
        }

        self.try_make_room_zero_probe(need, cur_pos, frame_count);
        if self.live_bytes.saturating_add(need) <= self.exact_len {
            self.maybe_compact_evictable_frames();
            return Ok(true);
        }

        self.try_make_room_bounded_probe(need, cur_pos, frame_count);
        self.maybe_compact_evictable_frames();
        Ok(self.live_bytes.saturating_add(need) <= self.exact_len)
    }

    fn try_append_bytes(&mut self, bytes: &[u8], cur_pos: usize) -> Result<bool, Error> {
        if self.live_bytes.saturating_add(bytes.len()) > self.exact_len
            && (bytes.len() > self.exact_len
                || !self.try_make_room(bytes.len(), cur_pos, self.obj_frames.len())?)
        {
            return Ok(false);
        }
        self.ensure_write_room(1)?;
        let start = self.arena.len();
        self.arena.extend_from_slice(bytes);
        self.live_bytes = self.live_bytes.saturating_add(bytes.len());
        Self::link_written_span(&mut self.pieces, &mut self.cur_chain, start, bytes.len())?;
        Ok(true)
    }

    fn try_append_str(&mut self, pos: usize) -> Result<ScalarEmit, Error> {
        self.ensure_write_room(1)?;
        let rem = self.exact_len.saturating_sub(self.live_bytes);
        let start = self.arena.len();
        let limit = start.saturating_add(rem);
        if let Some(next_i) = try_write_canonical_str(self.raw, pos, &mut self.arena, limit)? {
            let written = self.arena.len().saturating_sub(start);
            self.live_bytes = self.live_bytes.saturating_add(written);
            Self::link_written_span(&mut self.pieces, &mut self.cur_chain, start, written)?;
            return Ok(ScalarEmit::Written(next_i, written));
        }
        self.arena.truncate(start);

        let (next_i, need) = canonical_str_len(self.raw, pos)?;
        if need > self.exact_len || !self.try_make_room(need, pos, self.obj_frames.len())? {
            return Ok(ScalarEmit::OverBudget {
                next_i,
                canon_len: need,
            });
        }
        self.ensure_write_room(1)?;
        let rem = self.exact_len.saturating_sub(self.live_bytes);
        let start = self.arena.len();
        let limit = start.saturating_add(rem);
        let Some(next_i) = try_write_canonical_str(self.raw, pos, &mut self.arena, limit)? else {
            self.arena.truncate(start);
            return Ok(ScalarEmit::OverBudget {
                next_i,
                canon_len: need,
            });
        };
        let written = self.arena.len().saturating_sub(start);
        self.live_bytes = self.live_bytes.saturating_add(written);
        Self::link_written_span(&mut self.pieces, &mut self.cur_chain, start, written)?;
        Ok(ScalarEmit::Written(next_i, written))
    }

    fn try_append_scalar(&mut self, pos: usize, c: u8) -> Result<ScalarEmit, Error> {
        match c {
            b'"' => self.try_append_str(pos),
            b't' | b'f' | b'n' => {
                let n = scan_literal(self.raw, pos).ok_or_else(|| syntax("invalid literal"))?;
                let slice = self.raw.get(pos..n).unwrap_or_default();
                if !self.try_append_bytes(slice, pos)? {
                    return Ok(ScalarEmit::OverBudget {
                        next_i: n,
                        canon_len: slice.len(),
                    });
                }
                Ok(ScalarEmit::Written(n, slice.len()))
            }
            _ => {
                let n = scan_number(self.raw, pos).ok_or_else(|| syntax("invalid character"))?;
                let buf = canonical_number_buf(self.raw.get(pos..n).unwrap_or_default())?;
                if !self.try_append_bytes(buf.as_slice(), pos)? {
                    return Ok(ScalarEmit::OverBudget {
                        next_i: n,
                        canon_len: buf.as_slice().len(),
                    });
                }
                Ok(ScalarEmit::Written(n, buf.as_slice().len()))
            }
        }
    }

    fn push_member_and_index(
        &mut self,
        mem_start: usize,
        member: PieceMember,
    ) -> Result<(), Error> {
        let rel = self.emit_members.len() - mem_start;
        let is_concrete = !member.chain.is_empty();
        let key_hash = member.key_hash;
        fallible_push(&mut self.emit_members, member)?;
        #[cfg(test)]
        {
            self.total_members_pushed = self.total_members_pushed.saturating_add(1);
        }
        if is_concrete {
            self.evict_heap_insert_top(rel)?;
        }
        let Some(frame) = self.obj_frames.last_mut() else {
            return Err(syntax("internal: missing piece object frame"));
        };
        if frame.has_key_index() {
            if let Some(idx) = self.key_indexes.last_mut() {
                let members = self.emit_members.get(mem_start..).unwrap_or_default();
                if members.len().saturating_mul(2) >= idx.slots.len() {
                    idx.grow(members)?;
                } else {
                    idx.insert_unique(key_hash, to_u32(rel)?);
                }
            }
        } else if rel + 1 > INLINE_OBJ_MEMBERS {
            let members = self.emit_members.get(mem_start..).unwrap_or_default();
            fallible_push(&mut self.key_indexes, KeyIndex::from_members(members)?)?;
            frame.flags |= EMIT_FLAG_HAS_KEY_INDEX;
        }
        Ok(())
    }

    fn erase_emitted_member(&mut self, mem_start: usize, rel: usize) {
        let abs = mem_start.saturating_add(rel);
        let Some((bytes, evict_pos)) = self
            .emit_members
            .get(abs)
            .filter(|slot| !slot.chain.is_empty())
            .map(|slot| (slot.chain.bytes as usize, slot.evict_pos))
        else {
            return;
        };
        self.live_bytes = self.live_bytes.saturating_sub(bytes);
        if let Some(slot) = self.emit_members.get_mut(abs) {
            slot.chain = PieceChain::EMPTY;
            slot.evict_pos = PIECE_NONE;
        }
        let f_idx = self.obj_frames.len().saturating_sub(1);
        if evict_pos != PIECE_NONE {
            let _ = self.evict_heap_remove(f_idx, evict_pos as usize);
        } else if let Some(frame) = self.obj_frames.last_mut() {
            frame.concrete_members = frame.concrete_members.saturating_sub(1);
        }
        if let Some(frame) = self.obj_frames.last_mut() {
            frame.flags &= !EMIT_FLAG_OUT_IN_SORTED_ORDER;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_parsed_member(
        &mut self,
        key_pos: usize,
        val_pos: usize,
        key_canon_len: usize,
        key_hash: u64,
        dup_rel: Option<usize>,
        i: &mut usize,
    ) -> Result<BeginEmit, Error> {
        let key_start = to_u32(key_pos)?;
        let val_start = to_u32(val_pos)?;
        let key_min_bytes = to_u32(key_canon_len.saturating_add(2))?;
        let Some(frame_copy) = self.obj_frames.last().copied() else {
            return Err(syntax("internal: missing piece object frame"));
        };
        let mem_start = frame_copy.mem_start as usize;

        if let Some(rel) = dup_rel {
            self.erase_emitted_member(mem_start, rel);
        }

        let f_idx = self.obj_frames.len().saturating_sub(1);
        let (has_concrete, was_in_evict_list) = if let Some(frame) = self.obj_frames.last_mut() {
            frame.pending_key_hash = key_hash;
            frame.pending_key_start = key_start;
            frame.pending_val_start = val_start;
            frame.pending_dup_rel = dup_rel
                .and_then(|r| u32::try_from(r).ok())
                .unwrap_or(EMPTY_KEY_SLOT);
            frame.pending_key_min_bytes = key_min_bytes;
            frame.pending_min_raw_len = 0;
            frame.pending_exact_raw_len = PIECE_NONE;
            (frame.concrete_members > 0, frame.in_evict_list())
        } else {
            (false, false)
        };
        if has_concrete {
            if !was_in_evict_list {
                self.push_evictable_frame(f_idx)?;
            } else if self.evict_p1_cursor >= self.evictable_frames.len()
                && self.evictable_frames.last().map(|&v| v as usize) == Some(f_idx)
            {
                self.evict_p1_cursor = self.evictable_frames.len().saturating_sub(1);
            }
        } else if was_in_evict_list {
            if let Some(frame) = self.obj_frames.last_mut() {
                frame.flags &= !EMIT_FLAG_IN_EVICT_LIST;
            }
            self.pop_evictable_frame(f_idx);
        }

        self.cur_chain = PieceChain::EMPTY;
        let wrote_key = matches!(self.try_append_str(key_pos)?, ScalarEmit::Written(_, _))
            && self.try_append_bytes(b":", val_pos)?;
        if !wrote_key {
            self.discard_cur_chain();
            let (val_end, val_min) = skip_valid_value_min_canon_len(self.raw, val_pos)?;
            let val_raw_len = to_u32(val_end.saturating_sub(val_pos))?;
            let slot_min_bytes =
                self.clamped_member_min_bytes(key_canon_len.saturating_add(1), val_min);
            *i = val_end;
            if let Some(rel) = dup_rel {
                if let Some(slot) = self.emit_members.get_mut(mem_start + rel) {
                    slot.key_start = key_start;
                    slot.val_start = val_start;
                    slot.val_raw_len = val_raw_len;
                    slot.min_bytes = slot_min_bytes;
                }
            } else {
                if let Some(frame) = self.obj_frames.last_mut() {
                    frame.flags &= !EMIT_FLAG_OUT_IN_SORTED_ORDER;
                }
                self.push_member_and_index(
                    mem_start,
                    PieceMember {
                        key_hash,
                        key_start,
                        val_start,
                        val_raw_len,
                        min_bytes: slot_min_bytes,
                        chain: PieceChain::EMPTY,
                        evict_pos: PIECE_NONE,
                    },
                )?;
            }
            return Ok(BeginEmit::Deferred);
        }

        *i = val_pos;
        Ok(BeginEmit::Value)
    }

    fn open_object(&mut self, next: usize, i: &mut usize) -> Result<Option<EmittedVal>, Error> {
        let (val_pos, key_canon_len, key_hash) = canonical_key_len_and_hash(self.raw, next)?;
        let first_min = 2_usize.saturating_add(key_canon_len).saturating_add(2);
        let replaced = self.cur_parent_is_obj() == Some(true);
        let next_active = self
            .active_min
            .saturating_add(first_min.saturating_sub(usize::from(replaced)));
        if next_active > self.exact_len {
            *i = skip_valid_obj_member_and_rest(self.raw, val_pos);
            self.last_over_budget_val_min = 2;
            return Ok(Some(EmittedVal::OverBudget));
        }
        if self.live_bytes >= self.exact_len
            && !self.try_make_room(1, next, self.obj_frames.len())?
        {
            *i = skip_valid_obj_member_and_rest(self.raw, val_pos);
            self.last_over_budget_val_min = 2;
            return Ok(Some(EmittedVal::OverBudget));
        }
        if let Some(parent) = self.obj_frames.last() {
            self.evict_heap.truncate(
                (parent.evict_heap_start as usize).saturating_add(parent.concrete_members as usize),
            );
        }
        let mem_start = to_u32(self.emit_members.len())?;
        let evict_heap_start = to_u32(self.evict_heap.len())?;
        let prefix_chain = self.cur_chain;
        self.cur_chain = PieceChain::EMPTY;
        fallible_push(
            &mut self.obj_frames,
            PieceObjFrame {
                pending_key_hash: 0,
                prefix_chain,
                min_bytes: to_u32(first_min)?,
                mem_start,
                pending_key_start: 0,
                pending_val_start: 0,
                pending_dup_rel: EMPTY_KEY_SLOT,
                pending_key_min_bytes: 0,
                pending_min_raw_len: 0,
                pending_exact_raw_len: PIECE_NONE,
                concrete_members: 0,
                evict_heap_start,
                flags: EMIT_FLAG_OUT_IN_SORTED_ORDER
                    | if replaced {
                        EMIT_FLAG_REPLACED_PLACEHOLDER
                    } else {
                        0
                    },
            },
        )?;
        #[cfg(test)]
        {
            if self.obj_frames.len() > self.max_obj_frames {
                self.max_obj_frames = self.obj_frames.len();
            }
        }
        if !self.stack.push(true) {
            return Err(syntax("exceeded max depth"));
        }
        self.active_min = next_active;
        match self.begin_parsed_member(next, val_pos, key_canon_len, key_hash, None, i)? {
            BeginEmit::Value => Ok(None),
            BeginEmit::Deferred => Ok(Some(EmittedVal::AlreadyHandled)),
            BeginEmit::NeedPieceTable => Err(syntax("internal: unexpected piece fallback")),
        }
    }

    fn open_array(&mut self, next: usize, i: &mut usize) -> Result<Option<EmittedVal>, Error> {
        let prev_is_obj = self.cur_parent_is_obj() == Some(true);
        let prev_is_arr = self.cur_parent_is_obj() == Some(false);
        let net_add = if prev_is_obj { 1 } else { 2 };
        let next_active = self.active_min.saturating_add(net_add);
        if next_active > self.exact_len || !self.try_append_bytes(b"[", *i)? {
            *i = skip_valid_value(self.raw, *i);
            self.last_over_budget_val_min = 2;
            return Ok(Some(EmittedVal::OverBudget));
        }
        if prev_is_arr {
            let Some(chain) = self.arr_chains.last_mut() else {
                return Err(syntax("internal: missing piece array chain"));
            };
            chain.min_bytes = chain.min_bytes.saturating_add(2);
        } else {
            fallible_push(
                &mut self.arr_chains,
                EmitArrChain {
                    min_bytes: 2,
                    replaced_placeholder: prev_is_obj,
                },
            )?;
        }
        if !self.stack.push(false) {
            return Err(syntax("exceeded max depth"));
        }
        self.active_min = next_active;
        *i = next;
        Ok(None)
    }

    fn start_value(&mut self, i: &mut usize) -> Result<Option<EmittedVal>, Error> {
        let Some(&c) = self.raw.get(*i) else {
            return Err(syntax("unexpected end of JSON input"));
        };
        match c {
            b'{' => {
                let next = skip_ws(self.raw, *i + 1);
                if self.raw.get(next) == Some(&b'}') {
                    let pos = *i;
                    *i = next + 1;
                    return Ok(Some(if self.try_append_bytes(b"{}", pos)? {
                        EmittedVal::Ok(2)
                    } else {
                        self.last_over_budget_val_min = 2;
                        EmittedVal::OverBudget
                    }));
                }
                self.open_object(next, i)
            }
            b'[' => {
                let next = skip_ws(self.raw, *i + 1);
                if self.raw.get(next) == Some(&b']') {
                    let pos = *i;
                    *i = next + 1;
                    return Ok(Some(if self.try_append_bytes(b"[]", pos)? {
                        EmittedVal::Ok(2)
                    } else {
                        self.last_over_budget_val_min = 2;
                        EmittedVal::OverBudget
                    }));
                }
                self.open_array(next, i)
            }
            _ => match self.try_append_scalar(*i, c)? {
                ScalarEmit::Written(next_i, written) => {
                    *i = next_i;
                    Ok(Some(EmittedVal::Ok(written)))
                }
                ScalarEmit::OverBudget { next_i, canon_len } => {
                    *i = next_i;
                    self.last_over_budget_val_min = canon_len;
                    Ok(Some(EmittedVal::OverBudget))
                }
            },
        }
    }

    fn unwind_top_object(&mut self, obj_end: usize, i: &mut usize) -> Result<EmitStep, Error> {
        let Some(frame) = self.obj_frames.pop() else {
            return Err(syntax("internal: unbalanced piece object"));
        };
        let popped_idx = self.obj_frames.len();
        self.pop_evictable_frame(popped_idx);
        self.evict_heap.truncate(frame.evict_heap_start as usize);
        if let Some(parent) = self.obj_frames.last() {
            self.evict_heap.truncate(
                (parent.evict_heap_start as usize).saturating_add(parent.concrete_members as usize),
            );
        }
        self.stack.pop();
        if frame.has_key_index() {
            let _ = self.key_indexes.pop();
        }
        let contrib =
            (frame.min_bytes as usize).saturating_sub(usize::from(frame.replaced_placeholder()));
        self.active_min = self.active_min.saturating_sub(contrib);
        let mem_start = frame.mem_start as usize;
        if let Some(slice) = self.emit_members.get(mem_start..) {
            for m in slice {
                self.live_bytes = self.live_bytes.saturating_sub(m.chain.bytes as usize);
            }
        }
        self.discard_cur_chain();
        self.cur_chain = frame.prefix_chain;
        self.emit_members.truncate(mem_start);
        *i = obj_end;
        self.last_over_budget_val_min = 2;
        Ok(EmitStep::Closed(EmittedVal::OverBudget))
    }

    fn chain_has_deferred(&self, chain: PieceChain) -> Result<bool, Error> {
        let mut scan = chain.head;
        while scan != PIECE_NONE {
            let Some(&p) = self.pieces.get(scan as usize) else {
                return Err(syntax("internal: invalid piece index"));
            };
            if p.len == PIECE_DEFERRED {
                return Ok(true);
            }
            scan = p.next;
        }
        Ok(false)
    }

    fn abort_inline_resolve(&mut self, i: &mut usize) -> Result<EmitStep, Error> {
        if self.base_obj_frames == 0 {
            return Err(syntax(
                "internal: root array element exceeded exact canonical length",
            ));
        }
        self.discard_cur_chain();
        let Some(rf) = self.inline_resolves.pop() else {
            return Err(syntax("internal: missing inline resolve frame"));
        };
        self.live_bytes = self
            .live_bytes
            .saturating_sub(rf.resolved_chain.bytes as usize)
            .saturating_sub(rf.pending_chain.bytes as usize);
        self.base_stack_depth = rf.prev_base_stack_depth as usize;
        self.base_obj_frames = rf.prev_base_obj_frames as usize;
        self.active_min = rf.saved_active_min;
        self.cur_chain = rf.prefix_chain;
        *i = rf.resume_pos as usize;
        self.last_over_budget_val_min = 2;
        Ok(EmitStep::Closed(EmittedVal::OverBudget))
    }

    fn advance_inline_resolve(&mut self, i: &mut usize) -> Result<EmitStep, Error> {
        loop {
            let Some(rf) = self.inline_resolves.last_mut() else {
                return Err(syntax("internal: missing inline resolve frame"));
            };
            if rf.pending_chain.is_empty() {
                let resolved = rf.resolved_chain;
                if self.chain_has_deferred(resolved)? {
                    if let Some(rf_mut) = self.inline_resolves.last_mut() {
                        rf_mut.pending_chain = resolved;
                        rf_mut.resolved_chain = PieceChain::EMPTY;
                    }
                    continue;
                }
                let Some(done_rf) = self.inline_resolves.pop() else {
                    return Err(syntax("internal: missing inline resolve frame"));
                };
                self.base_stack_depth = done_rf.prev_base_stack_depth as usize;
                self.base_obj_frames = done_rf.prev_base_obj_frames as usize;
                self.active_min = done_rf.saved_active_min;
                let exact_obj_bytes = done_rf.resolved_chain.bytes as usize;
                self.cur_chain = done_rf.prefix_chain;
                Self::concat_chains(
                    &mut self.pieces,
                    &mut self.cur_chain,
                    done_rf.resolved_chain,
                );
                *i = done_rf.resume_pos as usize;
                return Ok(EmitStep::Closed(EmittedVal::Ok(exact_obj_bytes)));
            }

            let head_idx = rf.pending_chain.head;
            let Some(&p) = self.pieces.get(head_idx as usize) else {
                return Err(syntax("internal: invalid piece index"));
            };
            if p.len != PIECE_DEFERRED {
                rf.pending_chain.head = p.next;
                if rf.pending_chain.head == PIECE_NONE {
                    rf.pending_chain.tail = PIECE_NONE;
                }
                rf.pending_chain.bytes = rf.pending_chain.bytes.saturating_sub(p.len);
                if let Some(pm) = self.pieces.get_mut(head_idx as usize) {
                    pm.next = PIECE_NONE;
                }
                Self::concat_chains(
                    &mut self.pieces,
                    &mut rf.resolved_chain,
                    PieceChain {
                        head: head_idx,
                        tail: head_idx,
                        bytes: p.len,
                    },
                );
                continue;
            }

            let Some(&slot) = self.deferred_slots.get(p.start as usize) else {
                return Err(syntax("internal: invalid deferred slot index"));
            };
            rf.pending_chain.head = p.next;
            if rf.pending_chain.head == PIECE_NONE {
                rf.pending_chain.tail = PIECE_NONE;
            }
            rf.pending_chain.bytes = rf.pending_chain.bytes.saturating_sub(slot.min_bytes);
            let outer_active_min = rf.saved_active_min;
            let elem_other_bytes =
                (rf.resolved_chain.bytes as usize).saturating_add(rf.pending_chain.bytes as usize);
            self.live_bytes = self.live_bytes.saturating_sub(slot.min_bytes as usize);

            self.cur_chain = PieceChain::EMPTY;
            let wrote_key = matches!(
                self.try_append_str(slot.key_start as usize)?,
                ScalarEmit::Written(_, _)
            ) && self.try_append_bytes(b":", slot.val_start as usize)?;
            if !wrote_key {
                return self.abort_inline_resolve(i);
            }
            let base_active_min = outer_active_min
                .saturating_add(elem_other_bytes)
                .saturating_add(self.cur_chain.bytes as usize);
            if base_active_min > self.exact_len {
                return self.abort_inline_resolve(i);
            }
            self.active_min = base_active_min;
            *i = slot.val_start as usize;
            return Ok(EmitStep::NextValue);
        }
    }

    fn finalize_top_object(&mut self, obj_end: usize, i: &mut usize) -> Result<EmitStep, Error> {
        let Some(frame_copy) = self.obj_frames.last().copied() else {
            return Err(syntax("internal: unbalanced piece object"));
        };
        let mem_start = frame_copy.mem_start as usize;
        let member_count = self.emit_members.len().saturating_sub(mem_start);
        let delim_bytes = member_count.saturating_add(1); // '{' + (k-1)*',' + '}'
        let mut deferred_count = 0_usize;
        let mut deferred_min_bytes = 0_usize;
        if let Some(members) = self.emit_members.get(mem_start..) {
            for m in members {
                if m.chain.is_empty() {
                    deferred_count = deferred_count.saturating_add(1);
                    deferred_min_bytes = deferred_min_bytes.saturating_add(m.min_bytes as usize);
                }
            }
        }
        let need_bytes = delim_bytes.saturating_add(deferred_min_bytes);
        if self.live_bytes.saturating_add(need_bytes) > self.exact_len {
            let ancestors = self.obj_frames.len().saturating_sub(1);
            let _ = self.try_make_room(need_bytes, obj_end, ancestors)?;
            if self.live_bytes.saturating_add(need_bytes) > self.exact_len {
                if self.obj_frames.len() <= 1 && self.base_obj_frames == 0 {
                    return Err(syntax("internal: root exceeded exact canonical length"));
                }
                return self.unwind_top_object(obj_end, i);
            }
        }
        self.ensure_write_room(delim_bytes.saturating_add(deferred_count))?;
        let Some(frame) = self.obj_frames.pop() else {
            return Err(syntax("internal: unbalanced piece object"));
        };
        let popped_idx = self.obj_frames.len();
        self.pop_evictable_frame(popped_idx);
        self.evict_heap.truncate(frame.evict_heap_start as usize);
        if let Some(parent) = self.obj_frames.last() {
            self.evict_heap.truncate(
                (parent.evict_heap_start as usize).saturating_add(parent.concrete_members as usize),
            );
        }
        self.stack.pop();
        if frame.has_key_index() {
            let _ = self.key_indexes.pop();
        }
        let contrib =
            (frame.min_bytes as usize).saturating_sub(usize::from(frame.replaced_placeholder()));
        self.active_min = self.active_min.saturating_sub(contrib);

        if !frame.out_in_sorted_order() {
            if let Some(slice) = self.emit_members.get_mut(mem_start..) {
                slice.sort_unstable_by(|a, b| {
                    cmp_decoded_json_str(self.raw, a.key_start as usize, b.key_start as usize)
                });
            }
        }

        let mut obj_chain = PieceChain::EMPTY;
        let open_pos = self.arena.len();
        self.arena.push(b'{');
        Self::link_written_span(&mut self.pieces, &mut obj_chain, open_pos, 1)?;
        let members = self.emit_members.get(mem_start..).unwrap_or_default();
        for (idx, m) in members.iter().enumerate() {
            if idx > 0 {
                let comma_pos = self.arena.len();
                self.arena.push(b',');
                Self::link_written_span(&mut self.pieces, &mut obj_chain, comma_pos, 1)?;
            }
            if m.chain.is_empty() {
                Self::link_deferred_piece(
                    &mut self.pieces,
                    &mut self.deferred_slots,
                    &mut obj_chain,
                    DeferredSlot {
                        key_start: m.key_start,
                        val_start: m.val_start,
                        min_bytes: m.min_bytes,
                    },
                )?;
            } else {
                Self::concat_chains(&mut self.pieces, &mut obj_chain, m.chain);
            }
        }
        let close_pos = self.arena.len();
        self.arena.push(b'}');
        Self::link_written_span(&mut self.pieces, &mut obj_chain, close_pos, 1)?;
        self.live_bytes = self.live_bytes.saturating_add(need_bytes);
        self.emit_members.truncate(mem_start);

        let may_have_deferred = deferred_count > 0 || frame.has_deferred();
        if may_have_deferred {
            match self.cur_parent_is_obj() {
                Some(false) => {
                    fallible_push(
                        &mut self.inline_resolves,
                        InlineResolveFrame {
                            resume_pos: to_u32(obj_end)?,
                            prev_base_stack_depth: to_u32(self.base_stack_depth)?,
                            prev_base_obj_frames: to_u32(self.base_obj_frames)?,
                            saved_active_min: self.active_min,
                            prefix_chain: frame.prefix_chain,
                            resolved_chain: PieceChain::EMPTY,
                            pending_chain: obj_chain,
                        },
                    )?;
                    self.base_stack_depth = self.stack.len;
                    self.base_obj_frames = self.obj_frames.len();
                    return self.advance_inline_resolve(i);
                }
                Some(true) => {
                    if let Some(parent) = self.obj_frames.last_mut() {
                        parent.flags |= EMIT_FLAG_HAS_DEFERRED;
                    }
                }
                None => {}
            }
        }

        let obj_bytes = obj_chain.bytes as usize;
        self.cur_chain = frame.prefix_chain;
        Self::concat_chains(&mut self.pieces, &mut self.cur_chain, obj_chain);
        *i = obj_end;
        Ok(EmitStep::Closed(EmittedVal::Ok(obj_bytes)))
    }

    fn commit_pending_member(&mut self, val: EmittedVal, val_end: usize) -> Result<(), Error> {
        let Some(frame_copy) = self.obj_frames.last().copied() else {
            return Err(syntax("internal: missing piece object frame"));
        };
        let committed = matches!(val, EmittedVal::Ok(_));
        let chain = if committed {
            let c = self.cur_chain;
            self.cur_chain = PieceChain::EMPTY;
            c
        } else {
            self.discard_cur_chain();
            PieceChain::EMPTY
        };
        let slot_min_bytes = if committed {
            chain.bytes
        } else {
            let val_min = self.last_over_budget_val_min.max(1);
            self.last_over_budget_val_min = 1;
            let key_prefix_bytes = (frame_copy.pending_key_min_bytes as usize).saturating_sub(1);
            self.clamped_member_min_bytes(key_prefix_bytes, val_min)
        };
        let val_raw_len = to_u32(val_end.saturating_sub(frame_copy.pending_val_start as usize))?;

        let mem_start = frame_copy.mem_start as usize;
        if frame_copy.pending_dup_rel != EMPTY_KEY_SLOT {
            let rel = frame_copy.pending_dup_rel as usize;
            let abs = mem_start.saturating_add(rel);
            if let Some(slot) = self.emit_members.get_mut(abs) {
                slot.key_start = frame_copy.pending_key_start;
                slot.val_start = frame_copy.pending_val_start;
                slot.val_raw_len = val_raw_len;
                slot.min_bytes = slot_min_bytes;
                slot.chain = chain;
                slot.evict_pos = PIECE_NONE;
            }
            if !chain.is_empty() {
                self.evict_heap_insert_top(rel)?;
            }
            if !committed {
                if let Some(frame) = self.obj_frames.last_mut() {
                    frame.flags &= !EMIT_FLAG_OUT_IN_SORTED_ORDER;
                }
            }
            return Ok(());
        }

        let mut keep_sorted = frame_copy.out_in_sorted_order() && committed;
        if keep_sorted {
            if let Some(prev) = self
                .emit_members
                .get(mem_start..)
                .and_then(<[PieceMember]>::last)
            {
                if cmp_decoded_json_str(
                    self.raw,
                    prev.key_start as usize,
                    frame_copy.pending_key_start as usize,
                ) != Ordering::Less
                {
                    keep_sorted = false;
                }
            }
        }
        if !keep_sorted {
            if let Some(frame) = self.obj_frames.last_mut() {
                frame.flags &= !EMIT_FLAG_OUT_IN_SORTED_ORDER;
            }
        }
        self.push_member_and_index(
            mem_start,
            PieceMember {
                key_hash: frame_copy.pending_key_hash,
                key_start: frame_copy.pending_key_start,
                val_start: frame_copy.pending_val_start,
                val_raw_len,
                min_bytes: slot_min_bytes,
                chain,
                evict_pos: PIECE_NONE,
            },
        )
    }

    fn step_obj_comma(&mut self, i: &mut usize) -> Result<EmitStep, Error> {
        let key_pos = skip_ws(self.raw, *i + 1);
        let (val_pos, key_canon_len, key_hash) = canonical_key_len_and_hash(self.raw, key_pos)?;
        let key_start = to_u32(key_pos)?;

        let Some(frame_copy) = self.obj_frames.last().copied() else {
            return Err(syntax("internal: missing piece object frame"));
        };
        let mem_start = frame_copy.mem_start as usize;
        let members = self.emit_members.get(mem_start..).unwrap_or_default();
        let key_index = frame_copy
            .has_key_index()
            .then(|| self.key_indexes.last())
            .flatten();
        let dup_rel = find_member_rel(self.raw, members, key_index, key_hash, key_start);

        if dup_rel.is_none() {
            let min_add = 1_usize.saturating_add(key_canon_len).saturating_add(2);
            let next_active = self.active_min.saturating_add(min_add);
            if next_active > self.exact_len {
                if self.obj_frames.len() <= 1 && self.base_obj_frames == 0 {
                    return Err(syntax("internal: root exceeded exact canonical length"));
                }
                let obj_end = skip_valid_obj_member_and_rest(self.raw, val_pos);
                return self.unwind_top_object(obj_end, i);
            }
            self.active_min = next_active;
            if let Some(frame) = self.obj_frames.last_mut() {
                frame.min_bytes = frame.min_bytes.saturating_add(to_u32(min_add)?);
            }
        }

        match self.begin_parsed_member(key_pos, val_pos, key_canon_len, key_hash, dup_rel, i)? {
            BeginEmit::Value => Ok(EmitStep::NextValue),
            BeginEmit::Deferred => Ok(EmitStep::LoopSameObj),
            BeginEmit::NeedPieceTable => Err(syntax("internal: unexpected piece fallback")),
        }
    }

    fn step_obj(&mut self, val: EmittedVal, i: &mut usize) -> Result<EmitStep, Error> {
        if val != EmittedVal::AlreadyHandled {
            self.commit_pending_member(val, *i)?;
        }

        *i = skip_ws(self.raw, *i);
        match self.raw.get(*i) {
            Some(b',') => self.step_obj_comma(i),
            Some(b'}') => {
                let obj_end = *i + 1;
                self.finalize_top_object(obj_end, i)
            }
            _ => Err(syntax("expected ',' or '}'")),
        }
    }

    fn bail_arr_chain(&mut self, i: &mut usize) -> Result<EmitStep, Error> {
        let mut arr_count = 0_usize;
        while self.cur_parent_is_obj() == Some(false) {
            self.stack.pop();
            arr_count += 1;
        }
        if let Some(chain) = self.arr_chains.pop() {
            let contrib =
                (chain.min_bytes as usize).saturating_sub(usize::from(chain.replaced_placeholder));
            self.active_min = self.active_min.saturating_sub(contrib);
        }
        if self.obj_frames.is_empty() {
            return Err(syntax(
                "internal: root array exceeded exact canonical length",
            ));
        }
        *i = skip_valid_after_arrs(self.raw, *i, arr_count);
        self.last_over_budget_val_min = 2;
        Ok(EmitStep::Closed(EmittedVal::OverBudget))
    }

    fn step_arr(&mut self, val: EmittedVal, i: &mut usize) -> Result<EmitStep, Error> {
        let EmittedVal::Ok(elem_len) = val else {
            return self.bail_arr_chain(i);
        };
        if elem_len > 0 {
            let next_active = self.active_min.saturating_add(elem_len);
            if next_active > self.exact_len {
                return self.bail_arr_chain(i);
            }
            if let Some(chain) = self.arr_chains.last_mut() {
                chain.min_bytes = chain.min_bytes.saturating_add(to_u32(elem_len)?);
            }
            self.active_min = next_active;
        }
        *i = skip_ws(self.raw, *i);
        match self.raw.get(*i) {
            Some(b',') => {
                let next_active = self.active_min.saturating_add(1);
                if next_active > self.exact_len || !self.try_append_bytes(b",", *i)? {
                    return self.bail_arr_chain(i);
                }
                if let Some(chain) = self.arr_chains.last_mut() {
                    chain.min_bytes = chain.min_bytes.saturating_add(1);
                }
                self.active_min = next_active;
                *i = skip_ws(self.raw, *i + 1);
                Ok(EmitStep::NextValue)
            }
            Some(b']') => {
                if !self.try_append_bytes(b"]", *i)? {
                    return self.bail_arr_chain(i);
                }
                self.stack.pop();
                let closed_len = if self.cur_parent_is_obj() == Some(false) {
                    0
                } else if let Some(chain) = self.arr_chains.pop() {
                    let contrib = (chain.min_bytes as usize)
                        .saturating_sub(usize::from(chain.replaced_placeholder));
                    self.active_min = self.active_min.saturating_sub(contrib);
                    chain.min_bytes as usize
                } else {
                    0
                };
                *i += 1;
                Ok(EmitStep::Closed(EmittedVal::Ok(closed_len)))
            }
            _ => Err(syntax("expected ',' or ']'")),
        }
    }

    fn emit_from_pos(
        &mut self,
        start_pos: usize,
        base_active_min: usize,
    ) -> Result<PieceChain, Error> {
        self.active_min = base_active_min;
        let mut i = start_pos;
        loop {
            let Some(mut val) = self.start_value(&mut i)? else {
                continue;
            };
            loop {
                match self.cur_parent_is_obj() {
                    None => {
                        if self.inline_resolves.is_empty() {
                            if !matches!(val, EmittedVal::Ok(_)) {
                                return Err(syntax(
                                    "internal: root value exceeded exact canonical length",
                                ));
                            }
                            debug_assert_eq!(self.active_min, base_active_min);
                            self.active_min = 0;
                            let chain = self.cur_chain;
                            self.cur_chain = PieceChain::EMPTY;
                            return Ok(chain);
                        }
                        if matches!(val, EmittedVal::Ok(_)) {
                            let member_chain = self.cur_chain;
                            self.cur_chain = PieceChain::EMPTY;
                            if let Some(rf) = self.inline_resolves.last_mut() {
                                Self::concat_chains(
                                    &mut self.pieces,
                                    &mut rf.resolved_chain,
                                    member_chain,
                                );
                            }
                            match self.advance_inline_resolve(&mut i)? {
                                EmitStep::NextValue => break,
                                EmitStep::LoopSameObj => val = EmittedVal::AlreadyHandled,
                                EmitStep::Closed(closed) => val = closed,
                                EmitStep::NeedPieceTable => {
                                    return Err(syntax("internal: unexpected piece fallback"));
                                }
                            }
                        } else {
                            match self.abort_inline_resolve(&mut i)? {
                                EmitStep::Closed(closed) => val = closed,
                                _ => {
                                    return Err(syntax(
                                        "internal: unexpected inline resolve abort step",
                                    ));
                                }
                            }
                        }
                    }
                    Some(true) => match self.step_obj(val, &mut i)? {
                        EmitStep::NextValue => break,
                        EmitStep::LoopSameObj => val = EmittedVal::AlreadyHandled,
                        EmitStep::Closed(closed) => val = closed,
                        EmitStep::NeedPieceTable => {
                            return Err(syntax("internal: unexpected piece fallback"));
                        }
                    },
                    Some(false) => match self.step_arr(val, &mut i)? {
                        EmitStep::NextValue => break,
                        EmitStep::LoopSameObj => val = EmittedVal::AlreadyHandled,
                        EmitStep::Closed(closed) => val = closed,
                        EmitStep::NeedPieceTable => {
                            return Err(syntax("internal: unexpected piece fallback"));
                        }
                    },
                }
            }
        }
    }

    fn resolve_deferred_and_flush(&mut self, mut root: PieceChain) -> Result<(), Error> {
        loop {
            if !self.chain_has_deferred(root)? {
                self.cur_chain = root;
                return self.flush_to_out();
            }

            self.resolved_chain = PieceChain::EMPTY;
            self.pending_chain = root;

            while !self.pending_chain.is_empty() {
                let head_idx = self.pending_chain.head;
                let Some(&p) = self.pieces.get(head_idx as usize) else {
                    return Err(syntax("internal: invalid piece index"));
                };
                if p.len != PIECE_DEFERRED {
                    self.pending_chain.head = p.next;
                    if self.pending_chain.head == PIECE_NONE {
                        self.pending_chain.tail = PIECE_NONE;
                    }
                    self.pending_chain.bytes = self.pending_chain.bytes.saturating_sub(p.len);
                    if let Some(pm) = self.pieces.get_mut(head_idx as usize) {
                        pm.next = PIECE_NONE;
                    }
                    Self::concat_chains(
                        &mut self.pieces,
                        &mut self.resolved_chain,
                        PieceChain {
                            head: head_idx,
                            tail: head_idx,
                            bytes: p.len,
                        },
                    );
                    continue;
                }

                let Some(&slot) = self.deferred_slots.get(p.start as usize) else {
                    return Err(syntax("internal: invalid deferred slot index"));
                };
                self.pending_chain.head = p.next;
                if self.pending_chain.head == PIECE_NONE {
                    self.pending_chain.tail = PIECE_NONE;
                }
                self.pending_chain.bytes = self.pending_chain.bytes.saturating_sub(slot.min_bytes);
                self.live_bytes = self.live_bytes.saturating_sub(slot.min_bytes as usize);

                self.cur_chain = PieceChain::EMPTY;
                let wrote_key = matches!(
                    self.try_append_str(slot.key_start as usize)?,
                    ScalarEmit::Written(_, _)
                ) && self.try_append_bytes(b":", slot.val_start as usize)?;
                if !wrote_key {
                    return Err(syntax(
                        "internal: resolved deferred key exceeded exact canonical length",
                    ));
                }
                let base_active_min = self.live_bytes;
                let member_chain = self.emit_from_pos(slot.val_start as usize, base_active_min)?;
                Self::concat_chains(&mut self.pieces, &mut self.resolved_chain, member_chain);
            }

            root = self.resolved_chain;
            self.resolved_chain = PieceChain::EMPTY;
        }
    }

    fn flush_to_out(&mut self) -> Result<(), Error> {
        debug_assert_eq!(self.active_min, 0);
        debug_assert_eq!(self.live_bytes, self.exact_len);
        let mut idx = self.cur_chain.head;
        while idx != PIECE_NONE {
            let Some(&p) = self.pieces.get(idx as usize) else {
                return Err(syntax("internal: invalid piece index"));
            };
            debug_assert_ne!(p.len, PIECE_DEFERRED);
            let start = p.start as usize;
            let end = start.saturating_add(p.len as usize);
            self.out
                .extend_from_slice(self.arena.get(start..end).unwrap_or_default());
            idx = p.next;
        }
        Ok(())
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy)]
struct PieceEmitStats {
    evict_frame_visits: usize,
    evict_member_visits: usize,
    max_obj_frames: usize,
    total_members_pushed: usize,
    peak_evictable_frames_len: usize,
    evict_compactions: usize,
}

#[cfg(test)]
fn emit_piece_table_any_with_stats(
    raw: &[u8],
    out: &mut Vec<u8>,
    exact_len: usize,
) -> Result<PieceEmitStats, Error> {
    let mut e = PieceEmitter::new(raw, out, exact_len)?;
    let start = skip_ws(raw, 0);
    let root = e.emit_from_pos(start, 0)?;
    e.resolve_deferred_and_flush(root)?;
    Ok(PieceEmitStats {
        evict_frame_visits: e.evict_frame_visits,
        evict_member_visits: e.evict_member_visits,
        max_obj_frames: e.max_obj_frames,
        total_members_pushed: e.total_members_pushed,
        peak_evictable_frames_len: e.peak_evictable_frames_len,
        evict_compactions: e.evict_compactions,
    })
}

#[cold]
#[inline(never)]
fn emit_piece_table_any(raw: &[u8], out: &mut Vec<u8>, exact_len: usize) -> Result<(), Error> {
    let mut e = PieceEmitter::new(raw, out, exact_len)?;
    let start = skip_ws(raw, 0);
    let root = e.emit_from_pos(start, 0)?;
    e.resolve_deferred_and_flush(root)
}

/// Pass 2 of the general two-pass canonicaliser: streams `raw` directly into
/// `out` (already exact-reserved to `exact_len`) with zero scratch allocations
/// on the fast path, enforcing cumulative active-ancestor minimum byte budgets
/// and switching to the zero-rotation [`PieceEmitter`] whenever in-place slice
/// rotations, shifts, or deferred replays exceed `4 * max(raw.len(), exact_len)`.
fn emit_general_any(raw: &[u8], out: &mut Vec<u8>, exact_len: usize) -> Result<(), Error> {
    let out_start = out.len();
    let out_limit = out_start
        .checked_add(exact_len)
        .ok_or_else(|| syntax("value too large to re-encode"))?;
    let need_piece_table = {
        let mut e = GeneralEmitter::new(raw, out, exact_len, out_limit);
        let mut i = skip_ws(raw, 0);
        let mut switch = false;

        'outer: loop {
            let Some(mut val) = e.start_value(&mut i)? else {
                continue;
            };
            loop {
                match e.stack.last_is_obj() {
                    None => {
                        if !matches!(val, EmittedVal::Ok(_)) {
                            return Err(syntax(
                                "internal: root value exceeded exact canonical length",
                            ));
                        }
                        debug_assert_eq!(e.active_min, 0);
                        break 'outer;
                    }
                    Some(true) => match e.step_obj(val, &mut i)? {
                        EmitStep::NextValue => break,
                        EmitStep::LoopSameObj => val = EmittedVal::AlreadyHandled,
                        EmitStep::Closed(closed) => val = closed,
                        EmitStep::NeedPieceTable => {
                            switch = true;
                            break 'outer;
                        }
                    },
                    Some(false) => match e.step_arr(val, &mut i)? {
                        EmitStep::NextValue => break,
                        EmitStep::LoopSameObj => val = EmittedVal::AlreadyHandled,
                        EmitStep::Closed(closed) => val = closed,
                        EmitStep::NeedPieceTable => {
                            switch = true;
                            break 'outer;
                        }
                    },
                }
            }
        }
        switch
    };
    if need_piece_table {
        out.truncate(out_start);
        return emit_piece_table_any(raw, out, exact_len);
    }
    Ok(())
}

/// Exact canonical byte length of [`canonical_any_bounded`] (including
/// last-wins duplicate object key deduplication).
///
/// Runs in **zero heap allocations** for all scalars, arrays, strictly-ordered
/// objects, and objects with up to 64 active distinct keys in any order at any
/// container nesting depth up to [`MAX_DEPTH`].
pub(crate) fn canonical_any_len(raw: &[u8]) -> Result<usize, Error> {
    if let Some(len) = scan_ordered_any(raw)? {
        return Ok(len);
    }
    measure_general_any(raw, usize::MAX)
}

/// Decodes `raw` into Go `interface{}` (`sigs.k8s.io/json` with preserved
/// ints) and appends its `json.Marshal` encoding to `out`, enforcing that the
/// emitted canonical bytes never exceed `max_bytes` and reserving **exact**
/// capacity (`out.capacity() == exact_len` when `out` starts empty) with zero
/// `Val` AST, array scratch, or retained sibling-plan allocations.
pub(crate) fn canonical_any_bounded(
    raw: &[u8],
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let start = out.len();
    let res = canonical_any_bounded_inner(raw, max_bytes, out);
    if res.is_err() {
        out.truncate(start);
    }
    res
}

fn canonical_any_bounded_inner(
    raw: &[u8],
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let start = out.len();
    if let Some(exact_len) = scan_ordered_any(raw)? {
        if exact_len > max_bytes {
            return Err(budget_exceeded());
        }
        out.try_reserve_exact(exact_len).map_err(|e| oom(&e))?;
        emit_ordered_any(raw, out)?;
        debug_assert_eq!(out.len() - start, exact_len);
        return Ok(());
    }

    let exact_len = measure_general_any(raw, max_bytes)?;
    if exact_len > max_bytes {
        return Err(budget_exceeded());
    }
    out.try_reserve_exact(exact_len).map_err(|e| oom(&e))?;
    emit_general_any(raw, out, exact_len)?;
    debug_assert_eq!(out.len() - start, exact_len);
    Ok(())
}

/// Decodes `raw` into Go `interface{}` (`sigs.k8s.io/json` with preserved
/// ints) and appends its `json.Marshal` encoding to `out`.
#[cfg(test)]
pub(crate) fn canonical_any(raw: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    canonical_any_bounded(raw, usize::MAX, out)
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
        for sample in [
            r#""<""#,
            r#""a<b>&c""#,
            r#""\u0041\u003c\ud83d\ude00\ud83d\/""#,
            "1.0",
            "-0",
            "-0.0",
            "1e20",
            "1e-7",
            "1e21",
            "1000000000000000.25",
            r#"{"b":1,"a":[1.0,-0,1e2,1.5e-7,1e21,12345678901234567890,-0.0,0.000001,"<"]}"#,
            "[[],{}]",
            "true",
            "false",
            "null",
        ] {
            let expected = any(sample).unwrap();
            assert_eq!(
                canonical_any_len(sample.as_bytes()).unwrap(),
                expected.len(),
                "canonical_any_len mismatch for {sample}"
            );
        }
        assert!(any("1e400").is_err());
        assert!(canonical_any_len(b"1e400").is_err());
        assert!(any("[1,]").is_err());
        assert!(canonical_any_len(b"[1,]").is_err());
        let deep = nest(MAX_DEPTH + 1);
        assert!(any(&deep).is_err());
        assert!(canonical_any_len(deep.as_bytes()).is_err());

        // Duplicate object keys (including Unicode escapes resolving to the
        // same key and larger overwritten values) must report exact
        // deduplicated canonical length and fit within the exact deduplicated
        // budget with exact capacity.
        for (input, expected) in [
            (r#"{"a":1,"a":2}"#, r#"{"a":2}"#),
            (r#"{"\u0061":1,"a":2}"#, r#"{"a":2}"#),
            (r#"{"\u0061":10,"a":2}"#, r#"{"a":2}"#),
            (r#"{"\u0061":[1,2,3,4,5],"a":2}"#, r#"{"a":2}"#),
            (r#"{"a":{"x":1,"x":2},"a":{"y":3}}"#, r#"{"a":{"y":3}}"#),
            (r#"{"a":[0,1,2,3]}"#, r#"{"a":[0,1,2,3]}"#),
            (r#"[{"a":1},{"a":2}]"#, r#"[{"a":1},{"a":2}]"#),
        ] {
            assert_eq!(any(input).unwrap(), expected);
            assert_eq!(
                canonical_any_len(input.as_bytes()).unwrap(),
                expected.len(),
                "deduplicated canonical_any_len mismatch for {input}"
            );
            let mut exact = Vec::new();
            canonical_any_bounded(input.as_bytes(), expected.len(), &mut exact).unwrap();
            assert_eq!(exact, expected.as_bytes());
            assert_eq!(exact.capacity(), expected.len());
            let mut tight = Vec::new();
            let err = canonical_any_bounded(input.as_bytes(), expected.len() - 1, &mut tight)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::BudgetExceeded);
            assert!(tight.is_empty());
        }
    }

    #[test]
    fn any_whitespace_wide_objects_and_overwritten_syntax_errors() {
        use std::fmt::Write as _;

        // Massive interior whitespace in containers stays within the exact
        // canonical byte budget with exact capacity.
        let ws_arr = format!("[{}0]", " ".repeat(10_000));
        let mut out_arr = Vec::new();
        canonical_any_bounded(ws_arr.as_bytes(), 3, &mut out_arr).unwrap();
        assert_eq!(out_arr, b"[0]");
        assert_eq!(out_arr.capacity(), 3);
        assert_eq!(
            canonical_any_bounded(ws_arr.as_bytes(), 2, &mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::BudgetExceeded
        );

        let ws_obj = format!(
            "{{{}\"a\":{}1,{}\"a\":{}2}}",
            " ".repeat(5_000),
            " ".repeat(5_000),
            " ".repeat(5_000),
            " ".repeat(5_000)
        );
        let mut out_obj = Vec::new();
        canonical_any_bounded(ws_obj.as_bytes(), 7, &mut out_obj).unwrap();
        assert_eq!(out_obj, br#"{"a":2}"#);
        assert_eq!(out_obj.capacity(), 7);
        assert_eq!(
            canonical_any_bounded(ws_obj.as_bytes(), 6, &mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::BudgetExceeded
        );

        // >16 distinct keys out-of-order (exercises `KeyIndex` spill + sort +
        // duplicate overwrite + plan compaction).
        let mut wide = String::from("{");
        for k in (0..40).rev() {
            if k < 39 {
                wide.push(',');
            }
            write!(wide, r#""k{k:02}":{{"z":{k},"y":1}}"#).unwrap();
        }
        wide.push_str(r#","k00":{"y":9,"z":0}}"#);
        let wide_out = any(&wide).unwrap();
        assert!(wide_out.starts_with(r#"{"k00":{"y":9,"z":0},"k01":{"y":1,"z":1}"#));
        assert_eq!(canonical_any_len(wide.as_bytes()).unwrap(), wide_out.len());
        let mut wide_exact = Vec::new();
        canonical_any_bounded(wide.as_bytes(), wide_out.len(), &mut wide_exact).unwrap();
        assert_eq!(wide_exact, wide_out.as_bytes());
        assert_eq!(wide_exact.capacity(), wide_out.len());

        // Syntax error inside an overwritten over-budget value is still caught.
        assert_eq!(
            canonical_any_bounded(br#"{"\u0061":[1,2,3,4,1e400],"a":2}"#, 7, &mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::Json
        );
    }

    /// Regression (R6 P2 #3): an array of 2,000 elements each overwriting a
    /// nested out-of-order object (`[{"k":{"b":0,"a":0},"k":0}, ...]`) runs in
    /// linear O(n) time (no quadratic `prune_span` scan) with exact capacity.
    #[test]
    fn array_of_overwritten_nested_objects_is_linear_time() {
        const COUNT: usize = 2_000;
        let elem = r#"{"k":{"b":0,"a":0},"k":0}"#;
        let mut input = String::with_capacity(COUNT * (elem.len() + 1) + 2);
        input.push('[');
        for idx in 0..COUNT {
            if idx > 0 {
                input.push(',');
            }
            input.push_str(elem);
        }
        input.push(']');

        let expected_elem = r#"{"k":0}"#;
        let expected_len = 2 + COUNT * expected_elem.len() + (COUNT - 1);

        let start = std::time::Instant::now();
        let measured = canonical_any_len(input.as_bytes()).unwrap();
        assert_eq!(measured, expected_len);
        let mut out = Vec::new();
        canonical_any_bounded(input.as_bytes(), expected_len, &mut out).unwrap();
        let took = start.elapsed();

        assert_eq!(out.len(), expected_len);
        assert_eq!(out.capacity(), expected_len);
        assert!(out.starts_with(br#"[{"k":0},{"k":0},"#));
        assert!(out.ends_with(br#",{"k":0}]"#));
        assert!(
            took < std::time::Duration::from_secs(2),
            "2,000-element overwritten-object array took {took:?} (expected linear O(n))"
        );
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

    /// The verbatim-ASCII fast path of `write_bytes_str` is byte-exact with
    /// the escaping path for every input (exhaustive over single bytes and
    /// all byte pairs, plus mixed strings), and the output round-trips
    /// through `decode_str`.
    #[test]
    fn write_bytes_str_fast_path_is_byte_exact() {
        let check = |v: &[u8]| {
            let (mut fast, mut slow) = (Vec::new(), Vec::new());
            write_bytes_str(v, &mut fast);
            write_bytes_str_escaping(v, &mut slow);
            assert_eq!(fast, slow, "input {v:?}");
            if let Ok(text) = std::str::from_utf8(v) {
                let mut back = String::new();
                let end = decode_str(&fast, 0, &mut back).unwrap();
                assert_eq!(end, fast.len(), "input {v:?}");
                assert_eq!(back, text, "input {v:?}");
            }
        };
        for x in 0..=u8::MAX {
            check(&[x]);
            check(&[b'a', x, b'z']);
            for y in 0..=u8::MAX {
                check(&[x, y]);
            }
        }
        for v in [
            "",
            "plain-name.example_1/2:3",
            "quote\"inside",
            "back\\slash",
            "ctrl\u{0}\u{1}\u{8}\t\n\u{b}\u{c}\r\u{1f}\u{7f}",
            "html <a href=\"x\">&amp;</a>",
            "non-ascii é ü 日本 🦀 \u{2028}\u{2029}",
            "~ !#$%'()*+,-./;=?@[]^`{|}",
        ] {
            check(v.as_bytes());
        }
        check(b"bad \xff utf8 \xe2\x82 tail");
        let expect = |v: &str, want: &str| assert_eq!(s(v), want, "input {v:?}");
        expect("abc-123", r#""abc-123""#);
        expect("a\"b\\c", r#""a\"b\\c""#);
        expect("<>&", r#""\u003c\u003e\u0026""#);
        expect("\u{0}\u{1f}\t", r#""\u0000\u001f\t""#);
        expect("\u{7f}é", "\"\u{7f}é\"");
    }

    /// Regression (R7 P2 #3): wrapping `{"b":0,"a":0}` in `MAX_DEPTH - 2`
    /// nested `{"x":...}` wrappers runs in strict linear O(N) time (zero
    /// quadratic child rescanning in `emit_general_any`) with exact output and
    /// exact capacity. Also exercises deferred-member replay and unequal-length
    /// in-place slice rotation.
    #[test]
    fn deeply_nested_unordered_objects_and_deferred_replay() {
        let depth = MAX_DEPTH - 2;
        let prefix = r#"{"x":"#.repeat(depth);
        let suffix = "}".repeat(depth);
        let input = format!(r#"{prefix}{{"b":0,"a":0}}{suffix}"#);
        let expected = format!(r#"{prefix}{{"a":0,"b":0}}{suffix}"#);

        let start = std::time::Instant::now();
        let measured = canonical_any_len(input.as_bytes()).unwrap();
        assert_eq!(measured, expected.len());
        let mut out = Vec::new();
        canonical_any_bounded(input.as_bytes(), expected.len(), &mut out).unwrap();
        let took = start.elapsed();

        assert_eq!(out, expected.as_bytes());
        assert_eq!(out.capacity(), expected.len());
        assert!(
            took < std::time::Duration::from_secs(2),
            "MAX_DEPTH-2 nested wrappers took {took:?} (expected linear O(N))"
        );

        // Deferred-member replay and non-tail duplicate erasure edge cases.
        for (raw, want) in [
            (r#"{"a":"12345","b":0,"a":0}"#, r#"{"a":0,"b":0}"#),
            (
                r#"{"a":"12345","b":{"d":0,"c":0},"a":0}"#,
                r#"{"a":0,"b":{"c":0,"d":0}}"#,
            ),
            (r#"{"a":1,"b":2,"a":3}"#, r#"{"a":3,"b":2}"#),
            (r#"{"c":100,"a":1,"b":20}"#, r#"{"a":1,"b":20,"c":100}"#),
            (
                r#"{"a":[1,{"x":"0123456789abcdef","y":1}],"a":0}"#,
                r#"{"a":0}"#,
            ),
            (
                r#"{"a":{"x":"0123456789abcdef","x":1},"b":0}"#,
                r#"{"a":{"x":1},"b":0}"#,
            ),
            (
                r#"{"a":{"x":"12345","y":0,"x":0},"b":0}"#,
                r#"{"a":{"x":0,"y":0},"b":0}"#,
            ),
        ] {
            let mut buf = Vec::new();
            canonical_any_bounded(raw.as_bytes(), want.len(), &mut buf).unwrap();
            assert_eq!(buf, want.as_bytes(), "raw={raw}");
            assert_eq!(buf.capacity(), want.len(), "raw={raw}");
        }
    }

    /// Regression (R7 P1 #1 + P2 #2 + P2 #3):
    /// - Overwritten huge inner objects bail immediately in Pass 2;
    /// - Nested `{"z":v,"a":0}` to depth 5,000 (and wide reversed/duplicate
    ///   objects, including piece-table compaction & deferred replay) run in
    ///   strict O(N + sum(k log k)) time with exact output and exact capacity;
    /// - Strictly sorted objects nested 321..=9,999 levels deep stay on the
    ///   zero-alloc ordered fast path.
    #[test]
    fn r8_nested_unordered_linear_time_and_deep_sorted_fast_path() {
        use std::fmt::Write as _;

        // 1. Nested `{"z":v,"a":0}` to depth 2,000 and 5,000 (linear O(N)).
        for depth in [2_000_usize, 5_000] {
            let mut input = String::with_capacity(depth * 12 + 1);
            for _ in 0..depth {
                input.push_str(r#"{"z":"#);
            }
            input.push('0');
            for _ in 0..depth {
                input.push_str(r#","a":0}"#);
            }
            let expected = format!("{}0{}", r#"{"a":0,"z":"#.repeat(depth), "}".repeat(depth));
            assert_eq!(expected.len(), depth * 12 + 1);

            let start = std::time::Instant::now();
            let measured = canonical_any_len(input.as_bytes()).unwrap();
            assert_eq!(measured, expected.len(), "depth={depth}");
            let mut out = Vec::new();
            canonical_any_bounded(input.as_bytes(), expected.len(), &mut out).unwrap();
            let took = start.elapsed();

            assert_eq!(out, expected.as_bytes(), "depth={depth}");
            assert_eq!(out.capacity(), expected.len(), "depth={depth}");
            assert!(
                took < std::time::Duration::from_secs(2),
                "nested {{\"z\":v,\"a\":0}} depth={depth} took {took:?} (expected linear O(N))"
            );
        }

        // 2. Wide reversed object (2,000 keys) + wide duplicate overwrite (forces
        //    piece-table fallback, KeyIndex, duplicate erasure, and arena compaction).
        let mut wide_rev = String::from("{");
        for k in (0..2_000_usize).rev() {
            if k < 1_999 {
                wide_rev.push(',');
            }
            write!(wide_rev, r#""k{k:04}":{k}"#).unwrap();
        }
        wide_rev.push('}');
        let mut wide_want = String::from("{");
        for k in 0..2_000_usize {
            if k > 0 {
                wide_want.push(',');
            }
            write!(wide_want, r#""k{k:04}":{k}"#).unwrap();
        }
        wide_want.push('}');
        let start = std::time::Instant::now();
        let mut out_rev = Vec::new();
        canonical_any_bounded(wide_rev.as_bytes(), wide_want.len(), &mut out_rev).unwrap();
        let took_rev = start.elapsed();
        assert_eq!(out_rev, wide_want.as_bytes());
        assert_eq!(out_rev.capacity(), wide_want.len());
        assert!(
            took_rev < std::time::Duration::from_secs(2),
            "2,000 reversed keys took {took_rev:?}"
        );

        // Piece-table arena compaction + deferred replay: large initial value
        // on `"z"`, 300 repeated duplicate overwrites on `"a"` with medium
        // values to push arena past 2*exact_len, plus nested unordered object,
        // ending with `"z":0` so deferred members replay cleanly.
        let mut compact_in = String::from(r#"{"z":"0123456789abcdef0123456789abcdef""#);
        for round in 0..200_usize {
            write!(
                compact_in,
                r#","m{round:03}":{{"b":{round},"a":0}},"a":"xxxxxxxx""#
            )
            .unwrap();
        }
        compact_in.push_str(r#","a":0,"z":0}"#);
        let mut compact_want = String::from(r#"{"a":0"#);
        for round in 0..200_usize {
            write!(compact_want, r#","m{round:03}":{{"a":0,"b":{round}}}"#).unwrap();
        }
        compact_want.push_str(r#","z":0}"#);
        let mut out_compact = Vec::new();
        canonical_any_bounded(compact_in.as_bytes(), compact_want.len(), &mut out_compact).unwrap();
        assert_eq!(out_compact, compact_want.as_bytes());
        assert_eq!(out_compact.capacity(), compact_want.len());

        // 3. Strictly sorted object at depth 321 and 1,001 hits scan_ordered_any_deep.
        for wrap in [320_usize, 1_000] {
            let input = format!(
                r#"{}{{"a":0,"b":0}}{}"#,
                r#"{"x":"#.repeat(wrap),
                "}".repeat(wrap)
            );
            assert_eq!(
                scan_ordered_any(input.as_bytes()).unwrap(),
                Some(input.len())
            );
            let mut out = Vec::new();
            canonical_any_bounded(input.as_bytes(), input.len(), &mut out).unwrap();
            assert_eq!(out, input.as_bytes());
            assert_eq!(out.capacity(), input.len());
        }
    }

    /// Regression (R8 P2 #2): nested same-size duplicates (`"a":0,"a":0`) and
    /// nested shrinking duplicates (`"a":"00",...,"a":0`) at depth 40 never
    /// trigger exponential `2^d` replay and finish in <50ms.
    #[test]
    fn r9_no_exponential_replay_same_size_and_shrinking() {
        const DEPTH: usize = 40;

        // 1. Astra R8 P2 #2 exact repro nested d = 40 deep:
        //    `{"p": <d levels of {"a":0,"a":0,"b":...}> "0123456789", "p":0, "z":"abcdefghijklmnopqrst"}`
        //    with `max_bytes = 34` (`{"p":0,"z":"abcdefghijklmnopqrst"}`).
        let mut input = String::from(r#"{"p":"#);
        for _ in 0..DEPTH {
            input.push_str(r#"{"a":0,"a":0,"b":"#);
        }
        input.push_str(r#""0123456789""#);
        for _ in 0..DEPTH {
            input.push('}');
        }
        input.push_str(r#","p":0,"z":"abcdefghijklmnopqrst"}"#);
        let expected = r#"{"p":0,"z":"abcdefghijklmnopqrst"}"#;
        assert_eq!(expected.len(), 34);

        let start = std::time::Instant::now();
        let mut out = Vec::new();
        canonical_any_bounded(input.as_bytes(), 34, &mut out).unwrap();
        let took = start.elapsed();

        assert_eq!(out, expected.as_bytes());
        assert_eq!(out.capacity(), 34);
        assert!(
            took < std::time::Duration::from_millis(50),
            "d=40 same-size dup replay took {took:?} (expected <50ms)"
        );

        let mut piece_out = Vec::with_capacity(34);
        emit_piece_table_any(input.as_bytes(), &mut piece_out, 34).unwrap();
        assert_eq!(piece_out, expected.as_bytes());

        // 2. Deeper shrinking nested duplicates d = 40 deep:
        //    `{"a":"00","b":{"a":"00","b":...,"b":"0123456789","a":0},"a":0}`
        let mut shrink_in = String::new();
        for _ in 0..DEPTH {
            shrink_in.push_str(r#"{"a":"00","b":"#);
        }
        shrink_in.push_str(r#""0123456789""#);
        for _ in 0..DEPTH {
            shrink_in.push_str(r#","a":0}"#);
        }
        let shrink_want = format!(
            "{}\"0123456789\"{}",
            r#"{"a":0,"b":"#.repeat(DEPTH),
            "}".repeat(DEPTH)
        );

        let start2 = std::time::Instant::now();
        let measured = canonical_any_len(shrink_in.as_bytes()).unwrap();
        assert_eq!(measured, shrink_want.len());
        let mut out2 = Vec::new();
        canonical_any_bounded(shrink_in.as_bytes(), shrink_want.len(), &mut out2).unwrap();
        let took2 = start2.elapsed();

        assert_eq!(out2, shrink_want.as_bytes());
        assert_eq!(out2.capacity(), shrink_want.len());
        assert!(
            took2 < std::time::Duration::from_millis(50),
            "d=40 shrinking nested dups took {took2:?} (expected <50ms)"
        );
    }

    /// Regression (R8 P1 #1 + P2 #2): heavy-light open-member eviction +
    /// post-root deferred resolution in `PieceEmitter` (both member orders at
    /// depth 40 + surviving evicted siblings) and exact array-sibling budget
    /// accounting through both `GeneralEmitter` and `PieceEmitter`.
    #[test]
    fn r9_piece_eviction_heavy_bloat_and_array_sibling() {
        use std::fmt::Write as _;

        const DEPTH: usize = 40;
        let pad = "x".repeat(400);

        // Order A: bloated dup `"a"` BEFORE nested `"b"`
        let mut order_a = String::new();
        for _ in 0..DEPTH {
            write!(order_a, r#"{{"a":"{pad}","b":"#).unwrap();
        }
        order_a.push('0');
        for _ in 0..DEPTH {
            order_a.push_str(r#","a":0}"#);
        }
        let expected_a = format!("{}0{}", r#"{"a":0,"b":"#.repeat(DEPTH), "}".repeat(DEPTH));

        let start_a = std::time::Instant::now();
        let mut out_a = Vec::new();
        canonical_any_bounded(order_a.as_bytes(), expected_a.len(), &mut out_a).unwrap();
        let took_a = start_a.elapsed();
        assert_eq!(out_a, expected_a.as_bytes());
        assert_eq!(out_a.capacity(), expected_a.len());
        assert!(
            took_a < std::time::Duration::from_millis(50),
            "d=40 heavy-bloat order A took {took_a:?}"
        );

        // Order B (mirror): nested `"a"` BEFORE bloated dup `"c"`
        let mut order_b = String::new();
        for _ in 0..DEPTH {
            order_b.push_str(r#"{"a":"#);
        }
        order_b.push('0');
        for _ in 0..DEPTH {
            write!(order_b, r#","c":"{pad}","c":0}}"#).unwrap();
        }
        let expected_b = format!(
            "{}0{}",
            r#"{"a":"#.repeat(DEPTH),
            r#","c":0}"#.repeat(DEPTH)
        );

        let start_b = std::time::Instant::now();
        let mut out_b = Vec::new();
        canonical_any_bounded(order_b.as_bytes(), expected_b.len(), &mut out_b).unwrap();
        let took_b = start_b.elapsed();
        assert_eq!(out_b, expected_b.as_bytes());
        assert_eq!(out_b.capacity(), expected_b.len());
        assert!(
            took_b < std::time::Duration::from_millis(50),
            "d=40 heavy-bloat order B took {took_b:?}"
        );

        // Surviving evicted sibling + deferred sibling in PieceEmitter
        let survive1 = format!(r#"{{"a":"{pad}","c":{{"x":"{pad}{pad}","x":0}}}}"#);
        let survive1_want = format!(r#"{{"a":"{pad}","c":{{"x":0}}}}"#);
        let mut survive1_out = Vec::with_capacity(survive1_want.len());
        emit_piece_table_any(survive1.as_bytes(), &mut survive1_out, survive1_want.len()).unwrap();
        assert_eq!(survive1_out, survive1_want.as_bytes());

        let survive2 = format!(r#"{{"a":"{pad}","b":{{"c":"{pad}","d":"{pad}","c":0}},"a":0}}"#);
        let survive2_want = format!(r#"{{"a":0,"b":{{"c":0,"d":"{pad}"}}}}"#);
        let mut survive2_out = Vec::with_capacity(survive2_want.len());
        emit_piece_table_any(survive2.as_bytes(), &mut survive2_out, survive2_want.len()).unwrap();
        assert_eq!(survive2_out, survive2_want.as_bytes());

        // Astra R8 P1 #1 array sibling + overwritten 65-key object through both
        // GeneralEmitter and PieceEmitter.
        let big_str = "x".repeat(768);
        let mut arr_in = format!(r#"["{big_str}",{{"p":{{"#);
        for k in 0..65_usize {
            if k > 0 {
                arr_in.push(',');
            }
            write!(arr_in, r#""k{k}":0"#).unwrap();
        }
        arr_in.push_str(r#"},"p":0}]"#);
        let arr_want = format!(r#"["{big_str}",{{"p":0}}]"#);
        assert_eq!(arr_want.len(), 780);

        let mut out = Vec::new();
        canonical_any_bounded(arr_in.as_bytes(), 780, &mut out).unwrap();
        assert_eq!(out, arr_want.as_bytes());
        assert_eq!(out.capacity(), 780);

        let mut piece_out = Vec::with_capacity(780);
        emit_piece_table_any(arr_in.as_bytes(), &mut piece_out, 780).unwrap();
        assert_eq!(piece_out, arr_want.as_bytes());
    }

    /// Regression (R9 P1): completed array element with deferred scalar OR
    /// container members must charge its exact canonical byte length into
    /// `EmitArrChain.min_bytes` / `active_min` so subsequent overwritten
    /// sibling objects (`{"p":{"u":0,"v":0},"p":0}` and 65-key `"p"`) bail
    /// immediately with zero retained inner members.
    #[test]
    fn r10_piece_deferred_array_element_exact_length_and_immediate_bail() {
        use std::fmt::Write as _;

        // 1. Exact Astra R9 P1 repro (deferred scalar string `"a"`).
        let repro =
            r#"[{"z":"0123456789abcdefg","a":"0123456789abcdef","z":0},{"p":{"u":0,"v":0},"p":0}]"#;
        let want = r#"[{"a":"0123456789abcdef","z":0},{"p":0}]"#;
        assert_eq!(want.len(), 40);

        let mut out = Vec::with_capacity(40);
        let stats = emit_piece_table_any_with_stats(repro.as_bytes(), &mut out, 40).unwrap();
        assert_eq!(out, want.as_bytes());
        // Element 0 pushes `"z"` and `"a"` (2 members); element 1 pushes `"p"`
        // (1 member) and MUST bail on `{"u":0,"v":0}` immediately without
        // opening a second object frame or pushing `"u"`/`"v"`.
        assert_eq!(
            stats.max_obj_frames, 1,
            "overwritten \"p\" inner object must bail immediately: {stats:?}"
        );
        assert_eq!(
            stats.total_members_pushed, 3,
            "zero members may be retained for overwritten \"p\" object: {stats:?}"
        );

        let mut bounded_out = Vec::new();
        canonical_any_bounded(repro.as_bytes(), 40, &mut bounded_out).unwrap();
        assert_eq!(bounded_out, want.as_bytes());
        assert_eq!(bounded_out.capacity(), 40);

        // 2. Same repro with a 65-key overwritten `"p"` object (scalar deferred `"a"`).
        let mut p65 = String::from(r#"{"p":{"#);
        for k in 0..65_usize {
            if k > 0 {
                p65.push(',');
            }
            write!(p65, r#""k{k}":0"#).unwrap();
        }
        p65.push_str(r#"},"p":0}"#);

        let repro_p65 =
            format!(r#"[{{"z":"0123456789abcdefg","a":"0123456789abcdef","z":0}},{p65}]"#);
        let mut out_p65 = Vec::with_capacity(40);
        let stats_p65 =
            emit_piece_table_any_with_stats(repro_p65.as_bytes(), &mut out_p65, 40).unwrap();
        assert_eq!(out_p65, want.as_bytes());
        assert_eq!(stats_p65.max_obj_frames, 1, "{stats_p65:?}");
        assert_eq!(stats_p65.total_members_pushed, 3, "{stats_p65:?}");

        // 3. Deferred container array (`"a":["0123456789abcdef"]`) + 65-key `"p"`.
        let arr_deferred = format!(
            r#"[{{"z":"0123456789abcdef0123456789","a":["0123456789abcdef"],"z":0}},{p65}]"#
        );
        let arr_want = r#"[{"a":["0123456789abcdef"],"z":0},{"p":0}]"#;
        let mut out_arr = Vec::with_capacity(arr_want.len());
        let stats_arr =
            emit_piece_table_any_with_stats(arr_deferred.as_bytes(), &mut out_arr, arr_want.len())
                .unwrap();
        assert_eq!(out_arr, arr_want.as_bytes());
        assert_eq!(stats_arr.max_obj_frames, 1, "{stats_arr:?}");
        assert_eq!(stats_arr.total_members_pushed, 3, "{stats_arr:?}");

        // 4. Deferred container object (`"a":{"x":"0123456789abcdef"}`) + 65-key `"p"`.
        let obj_deferred = format!(
            r#"[{{"z":"0123456789abcdef0123456789ab","a":{{"x":"0123456789abcdef"}},"z":0}},{p65}]"#
        );
        let obj_want = r#"[{"a":{"x":"0123456789abcdef"},"z":0},{"p":0}]"#;
        let mut out_obj = Vec::with_capacity(obj_want.len());
        let stats_obj =
            emit_piece_table_any_with_stats(obj_deferred.as_bytes(), &mut out_obj, obj_want.len())
                .unwrap();
        assert_eq!(out_obj, obj_want.as_bytes());
        // Element 0 pushes `"z"`, enters `"a"` and pushes `"x"` (before `"a"`
        // unwinds on `}`), pushes deferred `"a"`, inline-resolves `"a"` (pushes
        // `"x"`), and element 1 pushes `"p"` and bails immediately on `p65`
        // (total 5 members — zero of `p65`'s 65 keys are ever pushed).
        assert_eq!(stats_obj.total_members_pushed, 5, "{stats_obj:?}");

        // Compare against `{"p":{"u":0,"v":0},"p":0}`: identical member count
        // confirms `p`'s inner object never opens or retains any member.
        let obj_deferred_small_p = r#"[{"z":"0123456789abcdef0123456789ab","a":{"x":"0123456789abcdef"},"z":0},{"p":{"u":0,"v":0},"p":0}]"#;
        let mut out_obj_small_p = Vec::with_capacity(obj_want.len());
        let stats_obj_small_p = emit_piece_table_any_with_stats(
            obj_deferred_small_p.as_bytes(),
            &mut out_obj_small_p,
            obj_want.len(),
        )
        .unwrap();
        assert_eq!(out_obj_small_p, obj_want.as_bytes());
        assert_eq!(
            stats_obj.total_members_pushed,
            stats_obj_small_p.total_members_pushed
        );

        // 5. Nested deferred container inside a NON-deferred member `"a"` of
        //    an array element (`m("a").chain` is non-empty yet holds a
        //    `PIECE_DEFERRED` slot for `"x"`, exercising `EMIT_FLAG_HAS_DEFERRED`
        //    propagation + inline resolution) + 65-key `"p"` immediate bail.
        //    Using `\u0061` gives `"z"` raw length 33 > `"a"` raw length 32
        //    (preventing eviction) while keeping canon length 28 so `"a"`
        //    closes with a `PIECE_DEFERRED` slot for `"x"` inside `m("a").chain`.
        let inner_deferred_in = format!(
            r#"[{{"z":"0123456789abcdef012345678\u0061","a":{{"x":["0123456789abcdef"],"y":0}},"z":0}},{p65}]"#
        );
        let inner_deferred_want = r#"[{"a":{"x":["0123456789abcdef"],"y":0},"z":0},{"p":0}]"#;
        let mut inner_deferred_out = Vec::with_capacity(inner_deferred_want.len());
        let inner_deferred_stats = emit_piece_table_any_with_stats(
            inner_deferred_in.as_bytes(),
            &mut inner_deferred_out,
            inner_deferred_want.len(),
        )
        .unwrap();
        assert_eq!(inner_deferred_out, inner_deferred_want.as_bytes());
        // Element 0 pushes `"z"`, `"x"` (deferred inside `"a"`), `"y"`, `"a"`
        // (4 members — `"a"` closes WITHOUT unwinding, propagating
        // `EMIT_FLAG_HAS_DEFERRED` to element 0); element 1 pushes `"p"` (1
        // member) and bails immediately on `p65` (total 5).
        assert_eq!(
            inner_deferred_stats.total_members_pushed, 5,
            "{inner_deferred_stats:?}"
        );

        // 6. Nested deferred container inside an array element + outer bloated
        //    object ancestor (exercises inline-resolve abort/replay + nested
        //    deferred resolution inside an array element).
        let outer_pad = "q".repeat(40);
        let nested_in = format!(
            r#"{{"outer":"{outer_pad}","arr":[{{"z":"{outer_pad}","a":{{"y":"{outer_pad}","b":["0123456789abcdef"],"y":0}},"z":0}},{p65}],"outer":0}}"#
        );
        let nested_want =
            r#"{"arr":[{"a":{"b":["0123456789abcdef"],"y":0},"z":0},{"p":0}],"outer":0}"#;
        let mut nested_out = Vec::with_capacity(nested_want.len());
        emit_piece_table_any(nested_in.as_bytes(), &mut nested_out, nested_want.len()).unwrap();
        assert_eq!(nested_out, nested_want.as_bytes());
        let mut nested_bounded = Vec::new();
        canonical_any_bounded(nested_in.as_bytes(), nested_want.len(), &mut nested_bounded)
            .unwrap();
        assert_eq!(nested_bounded, nested_want.as_bytes());
        assert_eq!(nested_bounded.capacity(), nested_want.len());
    }

    /// Regression (R9 P2): `PieceEmitter::try_make_room` uses an O(1)-amortized
    /// eviction cursor (`evictable_frames` + `evict_head` + `evict_p1_cursor`)
    /// so frame visits scale linearly O(d) (not quadratically O(d^2)) on
    /// `order_a` at `d = 200` and `d = 800`.
    #[test]
    fn r10_piece_eviction_frame_visits_linear_on_order_a() {
        use std::fmt::Write as _;

        let build_order_a = |depth: usize| -> (String, String) {
            let pad = "x".repeat(400);
            let mut input = String::new();
            for _ in 0..depth {
                write!(input, r#"{{"a":"{pad}","b":"#).unwrap();
            }
            input.push('0');
            for _ in 0..depth {
                input.push_str(r#","a":0}"#);
            }
            let expected = format!("{}0{}", r#"{"a":0,"b":"#.repeat(depth), "}".repeat(depth));
            (input, expected)
        };

        let (in_200, want_200) = build_order_a(200);
        let mut out_200 = Vec::with_capacity(want_200.len());
        let stats_200 =
            emit_piece_table_any_with_stats(in_200.as_bytes(), &mut out_200, want_200.len())
                .unwrap();
        assert_eq!(out_200, want_200.as_bytes());

        let (in_800, want_800) = build_order_a(800);
        let mut out_800 = Vec::with_capacity(want_800.len());
        let stats_800 =
            emit_piece_table_any_with_stats(in_800.as_bytes(), &mut out_800, want_800.len())
                .unwrap();
        assert_eq!(out_800, want_800.as_bytes());

        // Each depth level has 2 distinct members (`"a"` and `"b"`), so
        // `total_members = 2 * depth`. Quadratic O(d^2) rescanning would yield
        // ~16x more visits at d=800 vs d=200 (hundreds of thousands of visits).
        assert!(
            stats_200.evict_frame_visits > 0,
            "order_a at d=200 must exercise eviction: {stats_200:?}"
        );
        assert!(
            stats_800.evict_frame_visits <= 5 * stats_200.evict_frame_visits,
            "evict_frame_visits must grow linearly (4x depth): d=200 -> {}, d=800 -> {}",
            stats_200.evict_frame_visits,
            stats_800.evict_frame_visits
        );
        assert!(
            stats_800.evict_frame_visits <= 8 * (2 * 800),
            "evict_frame_visits must be <= 8 * total_members: {}",
            stats_800.evict_frame_visits
        );

        // Also verify linear visits when wrapped in an outer un-evictable
        // heavy sibling frame (Pass 2 exhausts and removes the outer frame once).
        let heavy_escaped = r"\u0061".repeat(800); // 4,800 raw bytes, 800 canon bytes
        let wrapped_800 = format!(r#"{{"h":"{heavy_escaped}","w":{in_800},"h":0}}"#);
        let wrapped_want = format!(r#"{{"h":0,"w":{want_800}}}"#);
        let mut wrapped_out = Vec::with_capacity(wrapped_want.len());
        let wrapped_stats = emit_piece_table_any_with_stats(
            wrapped_800.as_bytes(),
            &mut wrapped_out,
            wrapped_want.len(),
        )
        .unwrap();
        assert_eq!(wrapped_out, wrapped_want.as_bytes());
        assert!(
            wrapped_stats.evict_frame_visits <= 8 * (2 * 801),
            "wrapped heavy-outer evict_frame_visits must stay O(N): {}",
            wrapped_stats.evict_frame_visits
        );
    }

    fn assert_linear_evict_visits(
        label: &str,
        build: impl Fn(usize) -> (String, String, usize),
        check_bounded: bool,
    ) -> (usize, usize) {
        let (raw_64, want_64, total_64) = build(64);
        let mut out_64 = Vec::with_capacity(want_64.len());
        let stats_64 =
            emit_piece_table_any_with_stats(raw_64.as_bytes(), &mut out_64, want_64.len()).unwrap();
        assert_eq!(out_64, want_64.as_bytes(), "{label} n=64 piece output");
        if check_bounded {
            let mut bounded_64 = Vec::new();
            canonical_any_bounded(raw_64.as_bytes(), want_64.len(), &mut bounded_64).unwrap();
            assert_eq!(bounded_64, want_64.as_bytes(), "{label} n=64 bounded");
            assert_eq!(bounded_64.capacity(), want_64.len(), "{label} n=64 cap");
        }

        let (raw_256, want_256, total_256) = build(256);
        let mut out_256 = Vec::with_capacity(want_256.len());
        let stats_256 =
            emit_piece_table_any_with_stats(raw_256.as_bytes(), &mut out_256, want_256.len())
                .unwrap();
        assert_eq!(out_256, want_256.as_bytes(), "{label} n=256 piece output");
        if check_bounded {
            let mut bounded_256 = Vec::new();
            canonical_any_bounded(raw_256.as_bytes(), want_256.len(), &mut bounded_256).unwrap();
            assert_eq!(bounded_256, want_256.as_bytes(), "{label} n=256 bounded");
            assert_eq!(bounded_256.capacity(), want_256.len(), "{label} n=256 cap");
        }

        assert!(
            stats_64.evict_member_visits > 0,
            "{label} at n=64 must exercise eviction: {stats_64:?}"
        );
        assert!(
            stats_256.evict_member_visits <= 5 * stats_64.evict_member_visits,
            "{label} evict_member_visits must scale linearly (4x width): n=64 -> {}, n=256 -> {}",
            stats_64.evict_member_visits,
            stats_256.evict_member_visits
        );
        assert!(
            stats_64.evict_member_visits <= 16 * total_64
                && stats_256.evict_member_visits <= 16 * total_256,
            "{label} evict_member_visits must stay O(N): n=64 -> {} (members={total_64}), n=256 -> {} (members={total_256})",
            stats_64.evict_member_visits,
            stats_256.evict_member_visits
        );
        (stats_64.evict_member_visits, stats_256.evict_member_visits)
    }

    /// Regression (R10 P2): per-frame indexed min-heap (`evict_heap`) ensures
    /// `evict_member_visits` scales strictly linearly `O(N)` on Astra's exact
    /// wide repeated-deferred-key repro (`n = 64`, `n = 256`) and on the
    /// alternating concrete-overwrite + deferred-key variant (`"k000":"aa","q":0`).
    #[test]
    fn r11_piece_eviction_member_visits_linear_wide_duplicates() {
        use std::fmt::Write as _;

        let build_want_wide = |n: usize| -> String {
            let mut want = String::from("{");
            for i in 0..n {
                if i > 0 {
                    want.push(',');
                }
                write!(want, r#""k{i:03}":"aa""#).unwrap();
            }
            want.push_str(r#","q":0,"z":0}"#);
            assert_eq!(want.len(), 12 * n + 13);
            want
        };

        let (astra_64, astra_256) = assert_linear_evict_visits(
            "astra_r10",
            |n| {
                let mut raw = String::from(r#"{"z":""#);
                for _ in 0..(n + 7) {
                    raw.push('x');
                }
                raw.push('"');
                for i in (0..n).rev() {
                    write!(raw, r#","k{i:03}":"aa""#).unwrap();
                }
                for _ in 0..n {
                    raw.push_str(r#","q":0"#);
                }
                raw.push_str(r#","z":0}"#);
                (raw, build_want_wide(n), 2 * n + 2)
            },
            true,
        );

        let (alt_64, alt_256) = assert_linear_evict_visits(
            "alternating_slot0",
            |n| {
                let mut raw = String::from(r#"{"k000":"aa","z":""#);
                for _ in 0..(n + 7) {
                    raw.push('x');
                }
                raw.push('"');
                for i in (1..n).rev() {
                    write!(raw, r#","k{i:03}":"aa""#).unwrap();
                }
                for _ in 0..n {
                    raw.push_str(r#","k000":"aa","q":0"#);
                }
                raw.push_str(r#","z":0}"#);
                (raw, build_want_wide(n), 3 * n + 2)
            },
            true,
        );

        println!(
            "r11 wide evict_member_visits: astra(64)={astra_64}, astra(256)={astra_256}, alt(64)={alt_64}, alt(256)={alt_256}"
        );
    }

    /// Regression (R10 P2): mixed-size selective eviction (exercising
    /// `evict_heap` sift-up + sift-down on arbitrary overwrites) and deep
    /// nested `order_a` with `"q":0` before `"b"` (verifying re-enlistment when
    /// a larger pending value arrives after a small pending value exhausted the
    /// frame).
    #[test]
    fn r11_piece_eviction_member_visits_mixed_and_nested_reenlist() {
        use std::fmt::Write as _;

        let (mix_64, mix_256) = assert_linear_evict_visits(
            "mixed_sizes",
            |n| {
                let mut raw = String::from(r#"{"z":""#);
                for _ in 0..(n + 20) {
                    raw.push('x');
                }
                raw.push('"');
                for i in (0..n).rev() {
                    let val = if i % 2 == 0 { "12345678" } else { "1234567890" };
                    write!(raw, r#","k{i:03}":"{val}""#).unwrap();
                }
                raw.push_str(r#","s":"aa""#);
                for _ in 0..n {
                    raw.push_str(r#","q":"12345","s":"aa","k001":"1234567890""#);
                }
                raw.push_str(r#","z":0}"#);

                let mut want = String::from("{");
                for i in 0..n {
                    if i > 0 {
                        want.push(',');
                    }
                    let val = if i % 2 == 0 { "12345678" } else { "1234567890" };
                    write!(want, r#""k{i:03}":"{val}""#).unwrap();
                }
                want.push_str(r#","q":"12345","s":"aa","z":0}"#);
                (raw, want, 4 * n + 3)
            },
            false,
        );

        const DEPTH: usize = 40;
        let pad = "x".repeat(700);
        let mut deep_in = String::new();
        for _ in 0..DEPTH {
            write!(deep_in, r#"{{"a":"{pad}","q":0,"b":"#).unwrap();
        }
        deep_in.push('0');
        for _ in 0..DEPTH {
            deep_in.push_str(r#","a":0}"#);
        }
        let deep_want = format!(
            "{}0{}",
            r#"{"a":0,"b":"#.repeat(DEPTH),
            r#","q":0}"#.repeat(DEPTH)
        );
        let mut deep_out = Vec::with_capacity(deep_want.len());
        let deep_stats =
            emit_piece_table_any_with_stats(deep_in.as_bytes(), &mut deep_out, deep_want.len())
                .unwrap();
        assert_eq!(deep_out, deep_want.as_bytes());
        assert!(
            deep_stats.evict_member_visits <= 16 * (3 * DEPTH),
            "nested order_a+q evict_member_visits must stay O(d): {deep_stats:?}"
        );
        assert!(
            deep_stats.evict_frame_visits <= 16 * (3 * DEPTH),
            "nested order_a+q evict_frame_visits must stay O(d): {deep_stats:?}"
        );
        println!(
            "r11 mixed/nested evict_member_visits: mix(64)={mix_64}, mix(256)={mix_256}, deep40={}",
            deep_stats.evict_member_visits
        );
    }

    /// Regression (R11 P2): `PieceEmitter::evictable_frames` stays strictly
    /// `O(live_frames)` across hundreds of child eviction/re-enlistment cycles
    /// for:
    /// (a) Astra's 2-frame parent+child cycle (trailing tombstones),
    /// (b) a 3-frame parent+middle+child cycle (interior tombstones while both
    ///     outer frames remain enlisted), and
    /// (c) an 8-frame nested interior-compaction case exercising in-place
    ///     `compact_evictable_frames` and `evict_p1_cursor` preservation.
    #[test]
    fn r12_piece_evictable_frames_bounded_trailing_and_interior_tombstones() {
        use std::fmt::Write as _;

        const CYCLES: usize = 250;

        // (a) 2-frame parent+child cycle (trailing tombstones).
        let pad_p = " ".repeat(30_000);
        let pad_20 = " ".repeat(20);
        let mut raw_2f = format!(r#"{{"p":[{pad_p}0],"c":{{"b":0"#);
        for _ in 0..CYCLES {
            write!(
                raw_2f,
                r#","a":"0123456789abcdef","b":[{pad_20}"0123456789abcdef012345"],"b":0"#
            )
            .unwrap();
        }
        raw_2f.push_str(r#"},"p":0}"#);
        let want_2f = r#"{"c":{"a":"0123456789abcdef","b":0},"p":0}"#;

        let mut out_2f = Vec::with_capacity(want_2f.len());
        let stats_2f =
            emit_piece_table_any_with_stats(raw_2f.as_bytes(), &mut out_2f, want_2f.len()).unwrap();
        assert_eq!(out_2f, want_2f.as_bytes());
        assert_eq!(stats_2f.max_obj_frames, 2, "{stats_2f:?}");
        assert!(
            stats_2f.evict_frame_visits >= CYCLES,
            "2-frame cycle must exercise eviction every round: {stats_2f:?}"
        );
        assert!(
            stats_2f.peak_evictable_frames_len <= 2,
            "2-frame trailing-tombstone peak_evictable_frames_len must stay <= 2: {stats_2f:?}"
        );
        let mut bounded_2f = Vec::new();
        canonical_any_bounded(raw_2f.as_bytes(), want_2f.len(), &mut bounded_2f).unwrap();
        assert_eq!(bounded_2f, want_2f.as_bytes());
        assert_eq!(bounded_2f.capacity(), want_2f.len());

        // (b) 3-frame parent+middle+child cycle (interior tombstones while
        //     outer frames 0 and 2 remain enlisted).
        let pad_p3 = " ".repeat(80_000);
        let pad_100 = " ".repeat(100);
        let mut raw_3f = format!(r#"{{"p":[{pad_p3}0],"m":{{"c":0"#);
        for _ in 0..CYCLES {
            write!(
                raw_3f,
                r#","a":"0123456789abcdef01234567","c":{{"x":[{pad_100}0],"y":"0123456789abcdef0123456789","x":0}},"c":0"#
            )
            .unwrap();
        }
        raw_3f.push_str(r#"},"d":"0123456789","p":0}"#);
        let want_3f = r#"{"d":"0123456789","m":{"a":"0123456789abcdef01234567","c":0},"p":0}"#;

        let mut out_3f = Vec::with_capacity(want_3f.len());
        let stats_3f =
            emit_piece_table_any_with_stats(raw_3f.as_bytes(), &mut out_3f, want_3f.len()).unwrap();
        assert_eq!(out_3f, want_3f.as_bytes());
        assert_eq!(stats_3f.max_obj_frames, 3, "{stats_3f:?}");
        assert!(
            stats_3f.evict_frame_visits >= CYCLES,
            "3-frame cycle must exercise eviction every round: {stats_3f:?}"
        );
        assert!(
            stats_3f.peak_evictable_frames_len <= 3,
            "3-frame interior-tombstone peak_evictable_frames_len must stay <= 3: {stats_3f:?}"
        );
        let mut bounded_3f = Vec::new();
        canonical_any_bounded(raw_3f.as_bytes(), want_3f.len(), &mut bounded_3f).unwrap();
        assert_eq!(bounded_3f, want_3f.as_bytes());
        assert_eq!(bounded_3f.capacity(), want_3f.len());

        // (c) 8-frame nested interior compaction: frames 0 and 7 remain
        //     enlisted while frames 1..=6 are tombstoned in the interior,
        //     triggering in-place `compact_evictable_frames` and preserving
        //     `evict_p1_cursor`.
        const MIDDLE_FRAMES: usize = 6;
        let pad_deep = " ".repeat(20_000);
        let mut raw_8f = format!(r#"{{"p":[{pad_deep}0],"n":"#);
        for _ in 0..MIDDLE_FRAMES {
            raw_8f.push_str(r#"{"a":"0123456789abcdef","n":"#);
        }
        write!(
            raw_8f,
            r#"{{"p":[{pad_deep}0],"b":[{pad_100}"0123456789abcdef0123","0123456789abcdef0123","0123456789abcdef0123","0123456789abcdef0123","0123456789abcdef0123","0123456789abcdef0123"],"b":0,"p":0}}"#
        )
        .unwrap();
        for _ in 0..MIDDLE_FRAMES {
            raw_8f.push('}');
        }
        raw_8f.push_str(r#","p":0}"#);

        let mut want_8f = String::from(r#"{"n":"#);
        for _ in 0..MIDDLE_FRAMES {
            want_8f.push_str(r#"{"a":"0123456789abcdef","n":"#);
        }
        want_8f.push_str(r#"{"b":0,"p":0}"#);
        for _ in 0..MIDDLE_FRAMES {
            want_8f.push('}');
        }
        want_8f.push_str(r#","p":0}"#);

        let mut out_8f = Vec::with_capacity(want_8f.len());
        let stats_8f =
            emit_piece_table_any_with_stats(raw_8f.as_bytes(), &mut out_8f, want_8f.len()).unwrap();
        assert_eq!(out_8f, want_8f.as_bytes());
        assert_eq!(stats_8f.max_obj_frames, MIDDLE_FRAMES + 2, "{stats_8f:?}");
        assert!(
            stats_8f.peak_evictable_frames_len <= MIDDLE_FRAMES + 2,
            "8-frame peak_evictable_frames_len must stay <= depth: {stats_8f:?}"
        );
        assert!(
            stats_8f.evict_compactions > 0,
            "8-frame interior tombstones must trigger in-place compaction: {stats_8f:?}"
        );

        println!(
            "r12 peak_evictable_frames_len: 2f={} (visits={}), 3f={} (visits={}), 8f={} (compactions={})",
            stats_2f.peak_evictable_frames_len,
            stats_2f.evict_frame_visits,
            stats_3f.peak_evictable_frames_len,
            stats_3f.evict_frame_visits,
            stats_8f.peak_evictable_frames_len,
            stats_8f.evict_compactions,
        );
    }
}

/// Equivalence of the SWAR string escaper against the previous per-byte
/// implementation (kept verbatim below as the reference oracle).
#[cfg(test)]
mod escape_equiv_tests {
    use super::{push_u00, write_bytes_str, write_str};

    /// The pre-SWAR `write_bytes_str`, byte for byte.
    fn reference(b: &[u8], out: &mut Vec<u8>) {
        out.reserve(b.len() + 2);
        out.push(b'"');
        let mut start = 0;
        let mut i = 0;
        while let Some(&c) = b.get(i) {
            if c >= 0x80 {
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

    fn check_bytes(b: &[u8]) {
        let (mut want, mut got) = (Vec::new(), Vec::new());
        reference(b, &mut want);
        write_bytes_str(b, &mut got);
        assert_eq!(got, want, "write_bytes_str({b:02x?})");
    }

    fn check(s: &str) {
        let (mut want, mut got) = (Vec::new(), Vec::new());
        reference(s.as_bytes(), &mut want);
        write_str(s, &mut got);
        assert_eq!(got, want, "write_str({s:?})");
        check_bytes(s.as_bytes());
    }

    /// Deterministic xorshift64* (no new dev-deps).
    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next_u64() % n as u64).unwrap()
        }
    }

    /// Characters on every escaping / UTF-8-length / `0xE2`-lead boundary.
    const INTERESTING: &[char] = &[
        '\0',
        '\u{1}',
        '\u{7}',
        '\u{8}',
        '\t',
        '\n',
        '\u{b}',
        '\u{c}',
        '\r',
        '\u{1f}',
        ' ',
        '!',
        '"',
        '&',
        '\'',
        '<',
        '=',
        '>',
        '\\',
        'a',
        '~',
        '\u{7f}',
        '\u{80}',
        '\u{7ff}',
        '\u{800}',
        '\u{1fff}',
        '\u{2000}',
        '\u{2027}',
        '\u{2028}',
        '\u{2029}',
        '\u{202a}',
        '\u{203f}',
        '\u{2040}',
        '\u{2fff}',
        '\u{3000}',
        '\u{d7ff}',
        '\u{e000}',
        '\u{fffd}',
        '\u{ffff}',
        '\u{10000}',
        '\u{10ffff}',
    ];

    #[test]
    fn every_code_point_alone_and_in_context() {
        let mut buf = String::new();
        for c in (0..=0x10_ffff_u32).filter_map(char::from_u32) {
            buf.clear();
            buf.push(c);
            check(&buf);
            buf.clear();
            buf.push_str("abcdefg");
            buf.push(c);
            buf.push_str("xyz\u{2028}");
            check(&buf);
        }
    }

    #[test]
    fn all_ascii_pairs() {
        for a in 0..0x80_u8 {
            for b in 0..0x80_u8 {
                check(std::str::from_utf8(&[a, b]).unwrap());
            }
        }
    }

    #[test]
    fn escapes_at_every_chunk_offset_in_long_ascii_runs() {
        let base = "k8s.io/some-long_label.value:0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        check(&base.repeat(64));
        for &c in INTERESTING {
            for at in 0..=base.len() {
                let mut s = String::from(base.get(..at).unwrap());
                s.push(c);
                s.push_str(base.get(at..).unwrap());
                check(&s);
            }
        }
    }

    #[test]
    fn random_strings_match_reference() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut s = String::new();
        for _ in 0..20_000 {
            s.clear();
            for _ in 0..rng.below(48) {
                let c = if rng.below(3) == 0 {
                    INTERESTING[rng.below(INTERESTING.len())]
                } else {
                    char::from(b'a' + u8::try_from(rng.below(26)).unwrap())
                };
                s.push(c);
            }
            check(&s);
        }
    }

    #[test]
    fn invalid_utf8_bytes_match_reference() {
        // Truncated / overlong / surrogate / stray-continuation sequences at
        // chunk boundaries, plus fully random bytes.
        let pieces: &[&[u8]] = &[
            b"a",
            b"\"",
            b"<",
            b"\x1f",
            b"\x80",
            b"\xbf",
            b"\xc0\x80",
            b"\xc2",
            b"\xe2",
            b"\xe2\x80",
            b"\xe2\x80\xa8",
            b"\xe2\x80\xa9",
            b"\xe2\x80\xaa",
            b"\xed\xa0\x80",
            b"\xf0\x9f",
            b"\xf0\x9f\x98\x80",
            b"\xf4\x90\x80\x80",
            b"\xff",
            b"abcdefgh",
        ];
        let mut rng = Rng(0x0123_4567_89ab_cdef);
        let mut b = Vec::new();
        for _ in 0..20_000 {
            b.clear();
            for _ in 0..rng.below(12) {
                b.extend_from_slice(pieces[rng.below(pieces.len())]);
            }
            check_bytes(&b);
            b.clear();
            for _ in 0..rng.below(24) {
                b.push(u8::try_from(rng.next_u64() & 0xff).unwrap());
            }
            check_bytes(&b);
        }
        for x in 0..=0xff_u8 {
            check_bytes(&[x]);
            check_bytes(&[b'a', x, b'b', b'c', b'd', b'e', b'f', b'g', b'h', x]);
        }
    }
}
