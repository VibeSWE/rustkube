//! Canonical re-encoding of preserved unknown JSON values, matching what kube-apiserver emits
//! for unstructured (`map[string]interface{}`) content: keys sorted bytewise, last duplicate
//! wins, integer literals that fit `int64` kept, every other number re-formatted from
//! `float64` with Go's `encoding/json` rules (non-finite values rejected, like
//! `strconv.ParseFloat`'s `ErrRange`), strings re-escaped HTML-safe.
//!
//! The walk is iterative: nesting lives in a heap-allocated [`Frame`] stack, so hostile
//! nesting costs heap, never call stack (a 512 KiB worker thread survives Go's full
//! 10 000-level limit). Output bytes are written exactly once into an append-only [`Rope`]
//! arena; a finished object is *spliced* into its parent (O(1) linked-chunk append) instead
//! of copied, and arrays stream straight into the enclosing sink, so `[[[…]]]` or
//! `{"a":{"a":…}}` cost O(input) bytes, not O(depth × input). When strict tracking is on,
//! duplicate keys inside the preserved subtree are reported with full paths, exactly like
//! `sigs.k8s.io/json`'s `objectInterface` / `arrayInterface`.

use std::collections::BTreeMap;

use super::de::unescape;
use super::scan::{MAX_DEPTH, skip_number, skip_string, skip_ws};
use super::ser::write_str;
use super::{EncodeError, Issues, PathMark, StrictKind, StrictPath};

/// Nesting cap for a whole document, preserved values included (Go `encoding/json`'s
/// scanner: depth 10 000 accepted, 10 001 rejected).
pub const MAX_CANON_DEPTH: usize = MAX_DEPTH;

/// Strict-finding sink: the current JSON path (pointing at the value being canonicalized)
/// and the decoder's findings.
pub(crate) struct Track<'t> {
    pub(crate) path: &'t mut StrictPath,
    pub(crate) issues: &'t mut Issues,
}

const NIL: usize = usize::MAX;

/// A run of arena bytes plus the next chunk of the same list.
#[derive(Clone, Copy)]
struct Chunk {
    start: usize,
    end: usize,
    next: usize,
}

/// A singly linked list of arena chunks (one canonical value, or a prefix of one).
#[derive(Clone, Copy)]
struct List {
    head: usize,
    tail: usize,
}

impl List {
    const EMPTY: List = List {
        head: NIL,
        tail: NIL,
    };
}

/// Append-only output arena. Every canonical byte is written once; containers are
/// assembled by linking chunk lists, and the root list is copied out once at the end.
#[derive(Default)]
struct Rope {
    bytes: Vec<u8>,
    chunks: Vec<Chunk>,
}

impl Rope {
    /// Adds the bytes written since `start` to the end of `list` (extending its last chunk
    /// when contiguous, which keeps scalar runs and array bodies to one chunk).
    fn seal(&mut self, list: &mut List, start: usize) {
        let end = self.bytes.len();
        if start == end {
            return;
        }
        if list.tail != NIL && self.chunks[list.tail].end == start {
            self.chunks[list.tail].end = end;
            return;
        }
        let id = self.chunks.len();
        self.chunks.push(Chunk {
            start,
            end,
            next: NIL,
        });
        if list.tail == NIL {
            list.head = id;
        } else {
            self.chunks[list.tail].next = id;
        }
        list.tail = id;
    }

    fn push(&mut self, list: &mut List, b: &[u8]) {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(b);
        self.seal(list, start);
    }

    /// Moves `other` onto the end of `list` in O(1).
    fn splice(&mut self, list: &mut List, other: List) {
        if other.head == NIL {
            return;
        }
        if list.tail == NIL {
            *list = other;
        } else {
            self.chunks[list.tail].next = other.head;
            list.tail = other.tail;
        }
    }

    fn write_to(&self, list: List, out: &mut Vec<u8>) {
        let mut c = list.head;
        while c != NIL {
            let Chunk { start, end, next } = self.chunks[c];
            out.extend_from_slice(&self.bytes[start..end]);
            c = next;
        }
    }
}

/// One open container. Arrays keep no buffer of their own: their bytes stream into the
/// innermost sink (the enclosing object member's value, or the root).
enum Frame {
    Obj {
        /// Completed members: sorted, last duplicate wins (`O(log n)` per member).
        members: BTreeMap<String, List>,
        /// Key of the member whose value is being produced (into the top sink).
        key: String,
        /// Path position to restore after each member.
        mark: PathMark,
    },
    Arr {
        /// Index of the element being produced.
        n: usize,
        /// Path position to restore after each element.
        mark: PathMark,
    },
}

/// Reads `"key" :` at `b[j]` (after whitespace); reports a duplicate within this literal and
/// pushes the key onto the path. Returns the key and the index after the colon.
fn member_key(
    b: &[u8],
    j: usize,
    members: &BTreeMap<String, List>,
    track: &mut Option<Track<'_>>,
) -> Result<(String, usize), usize> {
    let j = skip_ws(b, j);
    if b.get(j) != Some(&b'"') {
        return Err(j);
    }
    let (end, _) = skip_string(b, j)?;
    let mut key = String::new();
    unescape(&b[j + 1..end - 1], &mut key);
    let k = skip_ws(b, end);
    if b.get(k) != Some(&b':') {
        return Err(k);
    }
    if let Some(t) = track {
        t.path.push_key(&key);
        if members.contains_key(&key) {
            t.issues.push(StrictKind::Duplicate, t.path.as_str());
        }
    }
    Ok((key, k + 1))
}

/// Links `{"k":v,...}` (members already sorted) into one list.
fn close_object(rope: &mut Rope, members: BTreeMap<String, List>) -> List {
    let mut list = List::EMPTY;
    rope.push(&mut list, b"{");
    for (n, (k, v)) in members.into_iter().enumerate() {
        let start = rope.bytes.len();
        if n > 0 {
            rope.bytes.push(b',');
        }
        write_str(&k, &mut rope.bytes);
        rope.bytes.push(b':');
        rope.seal(&mut list, start);
        rope.splice(&mut list, v);
    }
    rope.push(&mut list, b"}");
    list
}

/// What to do after a value completes inside the top frame.
enum Step {
    /// Another member/element follows; its value starts at the index.
    Next(usize),
    /// The top container closed at the index (just past `}` / `]`).
    Close(usize),
}

/// Re-encodes the value at `b[i]` canonically into `out`; returns the index after it.
///
/// `outer_depth` is the number of containers already open around the value in the
/// enclosing document: Go caps the *whole* document at [`MAX_CANON_DEPTH`] levels, so the
/// value may open at most `MAX_CANON_DEPTH - outer_depth` more. With `track`, duplicate keys
/// inside the value are reported relative to `track.path`.
pub(crate) fn canonical_value(
    b: &[u8],
    i: usize,
    out: &mut Vec<u8>,
    outer_depth: usize,
    track: Option<Track<'_>>,
) -> Result<usize, usize> {
    canonicalize(b, i, &mut Rope::default(), out, outer_depth, track)
}

#[allow(clippy::too_many_lines)]
fn canonicalize(
    b: &[u8],
    i: usize,
    rope: &mut Rope,
    out: &mut Vec<u8>,
    outer_depth: usize,
    mut track: Option<Track<'_>>,
) -> Result<usize, usize> {
    let max_depth = MAX_CANON_DEPTH.saturating_sub(outer_depth);
    let mut stack: Vec<Frame> = Vec::new();
    // Where values are written: the root, then one sink per open object member.
    let mut sinks: Vec<List> = vec![List::EMPTY];
    let mut i = i;
    'value: loop {
        i = skip_ws(b, i);
        let sink = sinks.last_mut().ok_or(i)?;
        match b.get(i) {
            Some(&open @ (b'{' | b'[')) => {
                if stack.len() >= max_depth {
                    return Err(i);
                }
                let j = skip_ws(b, i + 1);
                let close = if open == b'{' { b'}' } else { b']' };
                if b.get(j) == Some(&close) {
                    rope.push(sink, &[open, close]);
                    i = j + 1;
                } else {
                    let mark = track
                        .as_ref()
                        .map_or_else(|| StrictPath::default().mark(), |t| t.path.mark());
                    if open == b'{' {
                        let members = BTreeMap::new();
                        let (key, after) = member_key(b, j, &members, &mut track)?;
                        stack.push(Frame::Obj { members, key, mark });
                        sinks.push(List::EMPTY);
                        i = after;
                    } else {
                        if let Some(t) = &mut track {
                            t.path.push_index(0);
                        }
                        rope.push(sink, b"[");
                        stack.push(Frame::Arr { n: 0, mark });
                        i = j;
                    }
                    continue 'value;
                }
            }
            Some(b'"') => {
                let (end, _) = skip_string(b, i)?;
                let mut s = String::new();
                unescape(&b[i + 1..end - 1], &mut s);
                let start = rope.bytes.len();
                write_str(&s, &mut rope.bytes);
                rope.seal(sink, start);
                i = end;
            }
            Some(b't') if b[i..].starts_with(b"true") => {
                rope.push(sink, b"true");
                i += 4;
            }
            Some(b'f') if b[i..].starts_with(b"false") => {
                rope.push(sink, b"false");
                i += 5;
            }
            Some(b'n') if b[i..].starts_with(b"null") => {
                rope.push(sink, b"null");
                i += 4;
            }
            Some(b'-' | b'0'..=b'9') => {
                let (end, int) = skip_number(b, i)?;
                let Ok(lit) = std::str::from_utf8(&b[i..end]) else {
                    return Err(i);
                };
                let start = rope.bytes.len();
                match (int, lit.parse::<i64>()) {
                    (true, Ok(v)) => {
                        let mut buf = [0u8; 20];
                        rope.bytes.extend_from_slice(super::itoa_i64(v, &mut buf));
                    }
                    // `PreserveInts` falls back to `float64`; out-of-range is an error.
                    _ => {
                        let Ok(f) = lit.parse::<f64>() else {
                            return Err(i);
                        };
                        if go_float(f, &mut rope.bytes).is_err() {
                            return Err(i);
                        }
                    }
                }
                rope.seal(sink, start);
                i = end;
            }
            _ => return Err(i),
        }
        // A value just completed: advance to the next member/element or close containers.
        loop {
            i = skip_ws(b, i);
            let step = match stack.last_mut() {
                None => {
                    let root = sinks.pop().ok_or(i)?;
                    rope.write_to(root, out);
                    return Ok(i);
                }
                Some(Frame::Obj { members, key, mark }) => {
                    let val = sinks.pop().ok_or(i)?;
                    members.insert(std::mem::take(key), val);
                    if let Some(t) = &mut track {
                        t.path.reset(*mark);
                    }
                    match b.get(i) {
                        Some(b',') => {
                            let (k, after) = member_key(b, i + 1, members, &mut track)?;
                            *key = k;
                            sinks.push(List::EMPTY);
                            Step::Next(after)
                        }
                        Some(b'}') => Step::Close(i + 1),
                        _ => return Err(i),
                    }
                }
                Some(Frame::Arr { n, mark }) => {
                    if let Some(t) = &mut track {
                        t.path.reset(*mark);
                    }
                    let sink = sinks.last_mut().ok_or(i)?;
                    match b.get(i) {
                        Some(b',') => {
                            rope.push(sink, b",");
                            *n += 1;
                            if let Some(t) = &mut track {
                                t.path.push_index(*n);
                            }
                            Step::Next(i + 1)
                        }
                        Some(b']') => {
                            rope.push(sink, b"]");
                            Step::Close(i + 1)
                        }
                        _ => return Err(i),
                    }
                }
            };
            match step {
                Step::Next(at) => {
                    i = at;
                    continue 'value;
                }
                Step::Close(at) => {
                    i = at;
                    if let Some(Frame::Obj { members, .. }) = stack.pop() {
                        let obj = close_object(rope, members);
                        let sink = sinks.last_mut().ok_or(i)?;
                        rope.splice(sink, obj);
                    }
                }
            }
        }
    }
}

/// Go `encoding/json` float64 formatting (`floatEncoder`): `strconv.AppendFloat(f, 'f' or
/// 'e', -1, 64)`, i.e. the shortest decimal that round-trips, `%f` style unless
/// `|f| < 1e-6 || |f| >= 1e21`, then `%e` with `e-07` cleaned to `e-7` and `e+21` kept.
/// NaN and ±Inf are rejected (Go: `UnsupportedValueError`) instead of emitting invalid JSON.
pub fn go_float(f: f64, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    if !f.is_finite() {
        return Err(EncodeError::UnsupportedFloat);
    }
    if f == 0.0 {
        out.extend_from_slice(if f.is_sign_negative() { b"-0" } else { b"0" });
        return Ok(());
    }
    if f < 0.0 {
        out.push(b'-');
    }
    let abs = f.abs();
    let (digits, exp) = go_shortest(abs);
    if !(1e-6..1e21).contains(&abs) {
        out.push(digits[0]);
        if digits.len() > 1 {
            out.push(b'.');
            out.extend_from_slice(&digits[1..]);
        }
        out.push(b'e');
        out.push(if exp < 0 { b'-' } else { b'+' });
        // `%e` prints at least two exponent digits; encoding/json trims `e-0X` to `e-X`
        // (positive exponents here are always >= 21).
        let mut buf = [0u8; 20];
        out.extend_from_slice(super::itoa_u64(u64::from(exp.unsigned_abs()), &mut buf));
    } else if exp < 0 {
        out.extend_from_slice(b"0.");
        out.resize(out.len() + (-exp - 1) as usize, b'0');
        out.extend_from_slice(&digits);
    } else {
        let int_len = exp as usize + 1;
        if digits.len() <= int_len {
            out.extend_from_slice(&digits);
            out.resize(out.len() + (int_len - digits.len()), b'0');
        } else {
            out.extend_from_slice(&digits[..int_len]);
            out.push(b'.');
            out.extend_from_slice(&digits[int_len..]);
        }
    }
    Ok(())
}

/// Go's shortest round-trip digits of a finite `v > 0`: `(d1 d2 … dn, e)` with
/// `v ≈ d1.d2…dn × 10^e`.
///
/// Rust's shortest mode (`{:e}`) finds the same minimal length `n`, but when two `n`-digit
/// decimals are equally close to the exact binary value it rounds *up*
/// (`1000000000000000.25` → `…0.3`), while Go's Ryū picks the closest candidate with ties to
/// *even* (`…0.2`). Rust's exact mode (`{:.prec$e}`) rounds the exact value to `n` digits
/// half-to-even; when that decimal round-trips it is precisely Go's choice, otherwise the
/// only `n`-digit candidate inside the rounding interval is the shortest-mode one.
fn go_shortest(v: f64) -> (Vec<u8>, i32) {
    let shortest = split_sci(&format!("{v:e}"));
    let n = shortest.0.len();
    let exact = format!("{:.*e}", n - 1, v);
    if exact.parse::<f64>() == Ok(v) {
        split_sci(&exact)
    } else {
        shortest
    }
}

/// Splits Rust `{:e}` output (`d[.ddd]e[-]x`) into significant digits (trailing zeros
/// trimmed) and the decimal exponent.
fn split_sci(s: &str) -> (Vec<u8>, i32) {
    let (mant, exp) = s.split_once('e').unwrap_or((s, "0"));
    let mut digits: Vec<u8> = mant.bytes().filter(u8::is_ascii_digit).collect();
    while digits.len() > 1 && digits.last() == Some(&b'0') {
        digits.pop();
    }
    if digits.is_empty() {
        digits.push(b'0');
    }
    (digits, exp.parse().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn try_canon(s: &str) -> Result<String, usize> {
        let mut out = Vec::new();
        let end = canonical_value(s.as_bytes(), 0, &mut out, 0, None)?;
        assert_eq!(skip_ws(s.as_bytes(), end), s.len());
        Ok(String::from_utf8(out).unwrap())
    }

    fn canon(s: &str) -> String {
        try_canon(s).unwrap()
    }

    fn tracked(s: &str, base: &str) -> (String, Vec<String>) {
        let mut out = Vec::new();
        let mut path = StrictPath::default();
        if !base.is_empty() {
            path.push_key(base);
        }
        let before = path.mark();
        let mut issues = Issues::default();
        canonical_value(
            s.as_bytes(),
            0,
            &mut out,
            1,
            Some(Track {
                path: &mut path,
                issues: &mut issues,
            }),
        )
        .unwrap();
        assert_eq!(path.mark(), before, "path restored");
        (
            String::from_utf8(out).unwrap(),
            issues.list.iter().map(ToString::to_string).collect(),
        )
    }

    #[test]
    fn go_unstructured_rules() {
        assert_eq!(
            canon(
                r#" { "b" : 1 , "a" : [ 1.0 , 1e3, -0, 2.5e-7, 1e21, 9223372036854775808 ], "b": "<&>" } "#
            ),
            concat!(
                r#"{"a":[1,1000,0,2.5e-7,1e+21,9223372036854776000],"b":""#,
                "\\u003c\\u0026\\u003e",
                r#""}"#
            )
        );
        assert_eq!(
            canon(concat!(
                r#"{"z":{"y":null,"x":true},""#,
                "\\u0041",
                r#"":""#,
                "\\ud83d\\ude00",
                r#""}"#
            )),
            "{\"A\":\"\u{1F600}\",\"z\":{\"x\":true,\"y\":null}}"
        );
        assert_eq!(canon("-0.0"), "-0");
        assert_eq!(canon("123456789.125"), "123456789.125");
        assert_eq!(canon("0.000001"), "0.000001");
        assert_eq!(canon("0.0000001"), "1e-7");
        assert_eq!(canon("[[],{},[{}],{\"a\":[]}]"), "[[],{},[{}],{\"a\":[]}]");
        assert_eq!(canon("1e-400"), "0");
    }

    /// Regression (finding 4): `1e400` overflowed to `inf` and was emitted as `{"x":inf}`.
    #[test]
    fn non_finite_numbers_are_rejected() {
        for bad in [
            r#"{"x": 1e400}"#,
            r#"{"x": -1e400}"#,
            "[1, 2e308]",
            "1797693134862315708145274237317043567981e300",
        ] {
            assert!(try_canon(bad).is_err(), "{bad}");
        }
        let mut out = Vec::new();
        assert_eq!(
            go_float(f64::INFINITY, &mut out),
            Err(EncodeError::UnsupportedFloat)
        );
        assert_eq!(
            go_float(f64::NEG_INFINITY, &mut out),
            Err(EncodeError::UnsupportedFloat)
        );
        assert_eq!(
            go_float(f64::NAN, &mut out),
            Err(EncodeError::UnsupportedFloat)
        );
        assert!(out.is_empty());
        // The largest finite double still round-trips.
        assert_eq!(canon("1.7976931348623157e308"), "1.7976931348623157e+308");
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "{",
            "[1,]",
            "{\"a\"}",
            "{\"a\":1,}",
            "[1 2]",
            "{\"a\":1 \"b\":2}",
            "tru",
        ] {
            assert!(try_canon(bad).is_err(), "{bad}");
        }
        let deep = "[".repeat(MAX_CANON_DEPTH + 1);
        assert!(try_canon(&deep).is_err());
    }

    /// Regression (finding 3): duplicates inside preserved subtrees are reported with full
    /// `sigs.k8s.io/json` paths (`objectInterface` pushes keys, `arrayInterface` indexes).
    #[test]
    fn duplicates_inside_preserved_values_are_tracked() {
        let (out, issues) = tracked(
            r#"{"a":1,"a":2,"b":[{"c":1,"c":2},{"d":{"e":1,"e":2,"e":3}}],"a":3}"#,
            "x",
        );
        assert_eq!(out, r#"{"a":3,"b":[{"c":2},{"d":{"e":3}}]}"#);
        assert_eq!(
            issues,
            [
                "duplicate field \"x.a\"",
                "duplicate field \"x.b[0].c\"",
                "duplicate field \"x.b[1].d.e\"",
            ]
        );
        let (_, issues) = tracked(r#"{"a":{"a":1},"a":{"a":1,"a":2}}"#, "");
        assert_eq!(issues, ["duplicate field \"a\"", "duplicate field \"a.a\""]);
    }

    /// Regression (finding 5): the canonicalizer used to recurse (~1.5 KiB/frame in debug
    /// builds, 740 KiB at 512 levels). It must now run 512 and 10 000 levels on a 256 KiB
    /// stack.
    #[test]
    fn deep_nesting_uses_constant_stack() {
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                for depth in [512, MAX_CANON_DEPTH] {
                    let doc = format!(
                        "{}{}{}",
                        "{\"k\":[".repeat(depth / 2),
                        "0",
                        "]}".repeat(depth / 2)
                    );
                    let mut out = Vec::new();
                    let mut path = StrictPath::default();
                    let mut issues = Issues::default();
                    let end = canonical_value(
                        doc.as_bytes(),
                        0,
                        &mut out,
                        0,
                        Some(Track {
                            path: &mut path,
                            issues: &mut issues,
                        }),
                    )
                    .unwrap();
                    assert_eq!(end, doc.len());
                    assert_eq!(out, doc.as_bytes());
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// Regression (Astra 6.2 re-verification P2, `testdata/preserve/empty-key-path`): an
    /// empty key is a real path segment upstream, so the nested duplicate is `.a`, reported
    /// before the top-level `a`, in encounter order.
    #[test]
    fn empty_keys_are_path_segments() {
        let (out, issues) = tracked(r#"{"":{"a":1,"a":2},"a":1,"a":2}"#, "");
        assert_eq!(out, r#"{"":{"a":2},"a":2}"#);
        assert_eq!(issues, ["duplicate field \".a\"", "duplicate field \"a\""]);
        let (_, issues) = tracked(r#"{"":{"":{"z":1,"z":2}},"":1}"#, "");
        assert_eq!(issues, ["duplicate field \"..z\"", "duplicate field \"\""]);
        let (_, issues) = tracked(r#"[{"":[{"b":1,"b":2}]}]"#, "x");
        assert_eq!(issues, ["duplicate field \"x[0].[0].b\""]);
    }

    /// Regression (Astra 6.2 re-verification P2, `testdata/preserve/quoted-keys`): the
    /// finding text quotes the path with Go's `strconv.Quote`. Expected strings were
    /// produced by `sigs.k8s.io/json.UnmarshalStrict` (v0.0.0-20250730193827).
    #[test]
    fn finding_paths_are_go_quoted() {
        let key = r#""\u0001\t\u007f\u0085\u00a0\u2028\u200b\ufeff\u00e9\ud83d\ude00\\\"""#;
        let doc = format!(r#"{{"q\"k":{{"x":1,"x":2}},{key}:1,{key}:1}}"#);
        let (_, issues) = tracked(&doc, "");
        assert_eq!(
            issues,
            [
                r#"duplicate field "q\"k.x""#,
                "duplicate field \"\\x01\\t\\x7f\\u0085\\u00a0\\u2028\\u200b\\ufeff\u{e9}\u{1F600}\\\\\\\"\"",
            ]
        );
        let quote = |s: &str| {
            let mut q = String::new();
            super::super::go_quote(s, &mut q).unwrap();
            q
        };
        assert_eq!(quote(""), r#""""#);
        assert_eq!(
            quote("\u{7}\u{8}\u{c}\n\r\t\u{b}\0"),
            r#""\a\b\f\n\r\t\v\x00""#
        );
        assert_eq!(quote("a\u{301}"), "\"a\u{301}\"");
        assert_eq!(quote("\u{301}"), "\"\u{301}\"");
        assert_eq!(
            quote("\u{e000}\u{10ffff}\u{e0001}"),
            r#""\ue000\U0010ffff\U000e0001""#
        );
        assert_eq!(quote("\u{fffd}日本"), "\"\u{fffd}日本\"");
    }

    /// Regression (Astra 6.2 re-verification P2): Go's shortest formatting breaks ties
    /// between two equally short decimals toward the even digit, Rust's shortest mode
    /// rounds up. Every expectation is `json.Marshal(float64)` output from Go 1.27.
    #[test]
    // `1000000000000000.25` is exactly representable: the literal spells out the binary value
    // whose shortest decimal is a tie, which is the point of the test.
    #[allow(clippy::excessive_precision)]
    fn go_float_matches_encoding_json() {
        let fmt = |f: f64| {
            let mut out = Vec::new();
            go_float(f, &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        assert_eq!(
            1_000_000_000_000_000.25_f64.to_string(),
            "1000000000000000.3"
        );
        for (f, want) in [
            (1_000_000_000_000_000.25, "1000000000000000.2"),
            (1_000_000_000_000_000.75, "1000000000000000.8"),
            (-1_000_000_000_000_000.25, "-1000000000000000.2"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"),
            (-0.0, "-0"),
            (0.0, "0"),
            (123_456_789.125, "123456789.125"),
            (0.1, "0.1"),
            (5e-324, "5e-324"),
            (1.797_693_134_862_315_7e308, "1.7976931348623157e+308"),
            (9_007_199_254_740_992.0, "9007199254740992"),
            (1.5e-10, "1.5e-10"),
            (2.5e21, "2.5e+21"),
        ] {
            assert_eq!(fmt(f), want, "{f:e}");
        }
        assert_eq!(canon("1000000000000000.25"), "1000000000000000.2");
        assert_eq!(
            canon("[1e20, 1e21, 1e-6, 1e-7, -0.0]"),
            "[100000000000000000000,1e+21,0.000001,1e-7,-0]"
        );
        assert!(try_canon("1e400").is_err() && try_canon("-1e400").is_err());
    }

    /// Regression (Astra 6.2 re-verification P2): nested containers are spliced, not
    /// copied, so the bytes written are exactly the output bytes (the old per-level buffers
    /// copied O(depth × size): ~5 GB for this input).
    #[test]
    fn nested_containers_cost_linear_bytes() {
        let leaf = format!("\"{}\"", "x".repeat(1 << 20));
        for (open, close) in [("[", "]"), ("{\"k\":", "}"), ("[{\"k\":", "}]")] {
            let depth = 5_000 / open.matches(['[', '{']).count();
            let doc = format!("{}{leaf}{}", open.repeat(depth), close.repeat(depth));
            let mut rope = Rope::default();
            let mut out = Vec::new();
            let start = std::time::Instant::now();
            let end = canonicalize(doc.as_bytes(), 0, &mut rope, &mut out, 0, None).unwrap();
            assert_eq!(end, doc.len());
            assert_eq!(out, doc.as_bytes(), "{open}");
            assert_eq!(
                rope.bytes.len(),
                doc.len(),
                "every byte written once ({open})"
            );
            assert!(rope.chunks.len() <= 3 * depth + 3, "{}", rope.chunks.len());
            assert!(start.elapsed() < std::time::Duration::from_secs(10));
        }
    }

    /// Regression (Astra 6.2 re-verification P3): the cap counts the enclosing document.
    /// With `outer` levels already open, `MAX_CANON_DEPTH - outer` more are accepted (total
    /// 10 000) and one more is rejected (total 10 001), like Go's scanner.
    #[test]
    fn depth_cap_counts_enclosing_document() {
        for outer in [0, 1, 3, MAX_CANON_DEPTH - 1] {
            let n = MAX_CANON_DEPTH - outer;
            let ok = format!("{}{}", "[".repeat(n), "]".repeat(n));
            let mut out = Vec::new();
            assert_eq!(
                canonical_value(ok.as_bytes(), 0, &mut out, outer, None),
                Ok(ok.len())
            );
            assert_eq!(out, ok.as_bytes());
            let bad = format!("[{ok}]");
            assert!(canonical_value(bad.as_bytes(), 0, &mut Vec::new(), outer, None).is_err());
        }
        assert!(canonical_value(b"{}", 0, &mut Vec::new(), MAX_CANON_DEPTH, None).is_err());
        assert_eq!(
            canonical_value(b"7", 0, &mut Vec::new(), MAX_CANON_DEPTH, None),
            Ok(1)
        );
    }
}
