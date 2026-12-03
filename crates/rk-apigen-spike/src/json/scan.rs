//! Zero-`unsafe` 8-byte SWAR scanning primitives (ADR-021) plus a validating, iterative
//! value skipper (no recursion, so hostile nesting cannot overflow a 512 KiB worker stack).

/// `0x01` in every byte lane.
const LO: u64 = 0x0101_0101_0101_0101;
/// `0x80` in every byte lane.
const HI: u64 = 0x8080_8080_8080_8080;

/// Nonzero iff some byte of `x` is zero; the lowest flagged lane is exact.
#[inline(always)]
const fn has_zero(x: u64) -> u64 {
    x.wrapping_sub(LO) & !x & HI
}

/// Nonzero iff some byte equals `b`; the lowest flagged lane is exact.
#[inline(always)]
const fn has_byte(x: u64, b: u8) -> u64 {
    has_zero(x ^ (LO * b as u64))
}

/// Nonzero iff some byte is `< n` (`n <= 0x80`); the lowest flagged lane is exact.
#[inline(always)]
const fn has_less(x: u64, n: u8) -> u64 {
    x.wrapping_sub(LO * n as u64) & !x & HI
}

#[inline(always)]
fn load(b: &[u8], i: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(w)
}

/// Index of the first `"`, `\` or control byte at or after `i` (JSON string body scan).
#[inline]
pub fn find_string_special(b: &[u8], mut i: usize) -> usize {
    while i + 8 <= b.len() {
        let x = load(b, i);
        let m = has_byte(x, b'"') | has_byte(x, b'\\') | has_less(x, 0x20);
        if m != 0 {
            return i + (m.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < b.len() && b[i] != b'"' && b[i] != b'\\' && b[i] >= 0x20 {
        i += 1;
    }
    i
}

/// Index of the first byte Go's HTML-safe JSON string encoder must look at:
/// `"`, `\`, `<`, `>`, `&`, control bytes, and `0xE2` (possible U+2028/U+2029).
#[inline]
pub fn find_escape(b: &[u8], mut i: usize) -> usize {
    while i + 8 <= b.len() {
        let x = load(b, i);
        let m = has_byte(x, b'"')
            | has_byte(x, b'\\')
            | has_byte(x, b'<')
            | has_byte(x, b'>')
            | has_byte(x, b'&')
            | has_byte(x, 0xE2)
            | has_less(x, 0x20);
        if m != 0 {
            return i + (m.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < b.len() && !matches!(b[i], b'"' | b'\\' | b'<' | b'>' | b'&' | 0xE2 | 0..=0x1F) {
        i += 1;
    }
    i
}

/// Maximum nesting depth accepted anywhere (Go `encoding/json`: 10000).
pub const MAX_DEPTH: usize = 10_000;

/// JSON whitespace.
#[inline(always)]
pub fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

/// Skips whitespace from `i`.
#[inline]
pub fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && is_ws(b[i]) {
        i += 1;
    }
    i
}

/// Validates a string starting at the opening quote `b[i]`; returns the index after the
/// closing quote and whether it contained escapes.
pub fn skip_string(b: &[u8], i: usize) -> Result<(usize, bool), usize> {
    let mut j = i + 1;
    let mut escaped = false;
    loop {
        j = find_string_special(b, j);
        match b.get(j) {
            Some(b'"') => return Ok((j + 1, escaped)),
            Some(b'\\') => {
                escaped = true;
                match b.get(j + 1) {
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => j += 2,
                    Some(b'u') => {
                        if j + 6 > b.len() || !b[j + 2..j + 6].iter().all(u8::is_ascii_hexdigit) {
                            return Err(j);
                        }
                        j += 6;
                    }
                    _ => return Err(j),
                }
            }
            _ => return Err(j),
        }
    }
}

/// Validates a number at `b[i]`; returns `(end, is_integer_literal)`.
pub fn skip_number(b: &[u8], i: usize) -> Result<(usize, bool), usize> {
    let mut j = i;
    if b.get(j) == Some(&b'-') {
        j += 1;
    }
    match b.get(j) {
        Some(b'0') => j += 1,
        Some(b'1'..=b'9') => {
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
        }
        _ => return Err(j),
    }
    let mut int = true;
    if b.get(j) == Some(&b'.') {
        int = false;
        j += 1;
        let d = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j == d {
            return Err(j);
        }
    }
    if matches!(b.get(j), Some(b'e' | b'E')) {
        int = false;
        j += 1;
        if matches!(b.get(j), Some(b'+' | b'-')) {
            j += 1;
        }
        let d = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j == d {
            return Err(j);
        }
    }
    Ok((j, int))
}

fn skip_literal(b: &[u8], i: usize, lit: &[u8]) -> Result<usize, usize> {
    if b.len() >= i + lit.len() && &b[i..i + lit.len()] == lit {
        Ok(i + lit.len())
    } else {
        Err(i)
    }
}

/// Validates one complete JSON value starting at `b[i]` (after whitespace) and returns the
/// index just past it. Iterative: nesting lives in `stack` (one byte per level, reused).
pub fn skip_value(b: &[u8], i: usize, stack: &mut Vec<u8>) -> Result<usize, usize> {
    skip_value_at(b, i, stack, 0)
}

/// [`skip_value`] for a value nested inside `outer_depth` open containers of the enclosing
/// document: the whole document's nesting is capped at [`MAX_DEPTH`], exactly like Go's
/// scanner (`maxNestingDepth`: depth 10 000 accepted, 10 001 rejected).
pub fn skip_value_at(
    b: &[u8],
    i: usize,
    stack: &mut Vec<u8>,
    outer_depth: usize,
) -> Result<usize, usize> {
    let base = stack.len();
    let r = skip_inner(b, i, stack, base, MAX_DEPTH.saturating_sub(outer_depth));
    stack.truncate(base);
    r
}

fn skip_inner(
    b: &[u8],
    mut i: usize,
    stack: &mut Vec<u8>,
    base: usize,
    max_depth: usize,
) -> Result<usize, usize> {
    'value: loop {
        i = skip_ws(b, i);
        i = match b.get(i) {
            Some(b'{') => {
                if stack.len() - base >= max_depth {
                    return Err(i);
                }
                i = skip_ws(b, i + 1);
                if b.get(i) == Some(&b'}') {
                    i + 1
                } else {
                    stack.push(b'{');
                    if b.get(i) != Some(&b'"') {
                        return Err(i);
                    }
                    i = skip_ws(b, skip_string(b, i)?.0);
                    if b.get(i) != Some(&b':') {
                        return Err(i);
                    }
                    i += 1;
                    continue 'value;
                }
            }
            Some(b'[') => {
                if stack.len() - base >= max_depth {
                    return Err(i);
                }
                i = skip_ws(b, i + 1);
                if b.get(i) == Some(&b']') {
                    i + 1
                } else {
                    stack.push(b'[');
                    continue 'value;
                }
            }
            Some(b'"') => skip_string(b, i)?.0,
            Some(b't') => skip_literal(b, i, b"true")?,
            Some(b'f') => skip_literal(b, i, b"false")?,
            Some(b'n') => skip_literal(b, i, b"null")?,
            Some(b'-' | b'0'..=b'9') => skip_number(b, i)?.0,
            _ => return Err(i),
        };
        // After a complete value: close containers or move to the next element.
        loop {
            if stack.len() == base {
                return Ok(i);
            }
            i = skip_ws(b, i);
            let top = stack[stack.len() - 1];
            match (b.get(i), top) {
                (Some(b','), b'{') => {
                    i = skip_ws(b, i + 1);
                    if b.get(i) != Some(&b'"') {
                        return Err(i);
                    }
                    i = skip_ws(b, skip_string(b, i)?.0);
                    if b.get(i) != Some(&b':') {
                        return Err(i);
                    }
                    i += 1;
                    continue 'value;
                }
                (Some(b','), b'[') => {
                    i += 1;
                    continue 'value;
                }
                (Some(b'}'), b'{') | (Some(b']'), b'[') => {
                    stack.pop();
                    i += 1;
                }
                _ => return Err(i),
            }
        }
    }
}

/// The value of the *top-level* string member `key` of the JSON object document `b`
/// (last occurrence wins, like `json.Unmarshal` into a struct), unescaped. Only depth-1
/// members are considered: nested objects, arrays and string contents are skipped with the
/// validating [`skip_value`], so `{"metadata":{"labels":{"kind":"PodList"}}}` has no
/// top-level `kind`. Returns `None` when the member is absent, not a string, or the document
/// is not a well-formed object up to the point where scanning stops.
pub fn top_level_string(b: &[u8], key: &str) -> Option<String> {
    let mut stack = Vec::new();
    let mut found = None;
    let mut i = skip_ws(b, 0);
    if b.get(i) != Some(&b'{') {
        return None;
    }
    i = skip_ws(b, i + 1);
    if b.get(i) == Some(&b'}') {
        return None;
    }
    loop {
        if b.get(i) != Some(&b'"') {
            return None;
        }
        let (end, _) = skip_string(b, i).ok()?;
        let mut k = String::new();
        super::de::unescape(&b[i + 1..end - 1], &mut k);
        i = skip_ws(b, end);
        if b.get(i) != Some(&b':') {
            return None;
        }
        i = skip_ws(b, i + 1);
        let start = i;
        i = skip_value(b, i, &mut stack).ok()?;
        if k == key {
            found = match b[start] {
                b'"' => {
                    let mut v = String::new();
                    super::de::unescape(&b[start + 1..i - 1], &mut v);
                    Some(v)
                }
                _ => None,
            };
        }
        i = skip_ws(b, i);
        match b.get(i) {
            Some(b',') => i = skip_ws(b, i + 1),
            Some(b'}') => return found,
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swar_finds_first_special() {
        let s = b"abcdefghijklmnop\"qr";
        assert_eq!(find_string_special(s, 0), 16);
        assert_eq!(find_string_special(b"abc\x01", 0), 3);
        assert_eq!(find_escape(b"abcdefgh<", 0), 8);
        assert_eq!(find_escape("abcdefg\u{2028}".as_bytes(), 0), 7);
        assert_eq!(find_escape("héllo wörld".as_bytes(), 0), 13);
        assert_eq!(find_string_special(b"\x7f\x80\xff\xfe\x20\x21\x22", 0), 6);
    }

    #[test]
    fn skip_validates() {
        let mut st = Vec::new();
        for ok in [
            &b"{}"[..],
            b"[]",
            b"[1,-0,1.5e-3,\"x\\u00e9\",{\"a\":[null,true,false]}]",
            b" {\"a\" : { } } ",
        ] {
            let end = skip_value(ok, 0, &mut st).unwrap();
            assert_eq!(
                skip_ws(ok, end),
                ok.len(),
                "{}",
                String::from_utf8_lossy(ok)
            );
        }
        for bad in [
            &b"{,}"[..],
            b"[1,]",
            b"{\"a\"}",
            b"01",
            b"1.",
            b"-",
            b"\"\x01\"",
            b"\"\\x\"",
            b"[}",
            b"tru",
            b"{\"a\":1,}",
        ] {
            assert!(
                skip_value(bad, 0, &mut st).is_err()
                    || skip_ws(bad, skip_value(bad, 0, &mut st).unwrap()) != bad.len()
            );
        }
        let deep = vec![b'['; MAX_DEPTH + 1];
        assert!(skip_value(&deep, 0, &mut st).is_err());
    }

    /// Regression (Astra 6.2 re-verification P3): the cap is on the whole document, so a
    /// value nested `outer` levels deep may itself open only `MAX_DEPTH - outer` levels.
    #[test]
    fn skip_value_at_counts_enclosing_depth() {
        let mut st = Vec::new();
        for outer in [0, 1, 17, MAX_DEPTH - 1] {
            let ok = format!(
                "{}{}",
                "[".repeat(MAX_DEPTH - outer),
                "]".repeat(MAX_DEPTH - outer)
            );
            assert_eq!(
                skip_value_at(ok.as_bytes(), 0, &mut st, outer),
                Ok(ok.len())
            );
            let bad = format!("[{ok}]");
            assert!(skip_value_at(bad.as_bytes(), 0, &mut st, outer).is_err());
        }
        assert!(skip_value_at(b"[]", 0, &mut st, MAX_DEPTH).is_err());
        assert_eq!(skip_value_at(b"1", 0, &mut st, MAX_DEPTH), Ok(1));
    }

    /// Regression (Astra 6.2 re-verification P2): only depth-1 members count.
    #[test]
    fn top_level_string_ignores_nested_members() {
        let get = |s: &str| top_level_string(s.as_bytes(), "kind");
        assert_eq!(get(r#"{"kind":"PodList"}"#).as_deref(), Some("PodList"));
        assert_eq!(
            get("{ \"kind\" \t:\n \"PodList\" , \"items\": [] }").as_deref(),
            Some("PodList")
        );
        assert_eq!(
            get(r#"{"kind":"Pod","kind":"PodList"}"#).as_deref(),
            Some("PodList")
        );
        assert_eq!(get(r#"{"kind":"PodList","kind":7}"#), None);
        assert_eq!(
            get(r#"{"k\u0069nd":"Pod\u004cist"}"#).as_deref(),
            Some("PodList")
        );
        for nested in [
            r#"{"metadata":{"labels":{"kind":"PodList"}},"kind":"Pod"}"#,
            r#"{"metadata":{"labels":{"kind":"PodList"}}}"#,
            r#"{"x":["kind","PodList",{"kind":"PodList"}]}"#,
            r#"{"x":"\"kind\":\"PodList\""}"#,
            r#"{"x":{"kind" : "PodList"}, "kind" : "Pod"}"#,
            "[{\"kind\":\"PodList\"}]",
            "",
            "{",
        ] {
            assert_ne!(get(nested).as_deref(), Some("PodList"), "{nested}");
        }
    }
}
