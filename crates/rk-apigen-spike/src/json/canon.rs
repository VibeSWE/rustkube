//! Canonical re-encoding of preserved unknown JSON values, matching what kube-apiserver emits
//! for unstructured (`map[string]interface{}`) content: keys sorted bytewise, last duplicate
//! wins, integer literals that fit `int64` kept, every other number re-formatted from
//! `float64` with Go's `encoding/json` rules (non-finite values rejected, like
//! `strconv.ParseFloat`'s `ErrRange`), strings re-escaped HTML-safe.
//!
//! The walk is iterative: nesting lives in a heap-allocated [`Frame`] stack, so hostile
//! nesting costs heap, never call stack (a 512 KiB worker thread survives Go's full
//! 10 000-level limit). When strict tracking is on, duplicate keys inside the preserved
//! subtree are reported with full paths, exactly like `sigs.k8s.io/json`'s
//! `objectInterface` / `arrayInterface`.

use std::collections::BTreeMap;
use std::io::Write as _;

use super::de::unescape;
use super::scan::{MAX_DEPTH, skip_number, skip_string, skip_ws};
use super::ser::write_str;
use super::{EncodeError, Issues, StrictKind};

/// Nesting cap inside a preserved value (Go `encoding/json`: 10 000 levels).
pub const MAX_CANON_DEPTH: usize = MAX_DEPTH;

/// Strict-finding sink: the current JSON path (pointing at the value being canonicalized)
/// and the decoder's findings.
pub(crate) struct Track<'t> {
    pub(crate) path: &'t mut String,
    pub(crate) issues: &'t mut Issues,
}

/// One open container.
enum Frame {
    Obj {
        /// Completed members: sorted, last duplicate wins (`O(log n)` per member).
        members: BTreeMap<String, Vec<u8>>,
        /// Key of the member whose value is being produced.
        key: String,
        /// Canonical bytes of that value.
        val: Vec<u8>,
        /// Path length to restore after each member.
        path_len: usize,
    },
    Arr {
        /// Canonical bytes so far (starting with `[`).
        buf: Vec<u8>,
        /// Index of the element being produced.
        n: usize,
        /// Path length to restore after each element.
        path_len: usize,
    },
}

/// Where the value being produced is written.
fn target<'x>(stack: &'x mut [Frame], out: &'x mut Vec<u8>) -> &'x mut Vec<u8> {
    match stack.last_mut() {
        None => out,
        Some(Frame::Obj { val, .. }) => val,
        Some(Frame::Arr { buf, .. }) => buf,
    }
}

fn push_member(path: &mut String, key: &str) {
    if !path.is_empty() {
        path.push('.');
    }
    path.push_str(key);
}

fn push_index(path: &mut String, i: usize) {
    use std::fmt::Write;
    let _ = write!(path, "[{i}]");
}

/// Reads `"key" :` at `b[j]` (after whitespace); reports a duplicate within this literal and
/// pushes the key onto the path. Returns the key and the index after the colon.
fn member_key(
    b: &[u8],
    j: usize,
    members: &BTreeMap<String, Vec<u8>>,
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
        push_member(t.path, &key);
        if members.contains_key(&key) {
            t.issues.push(StrictKind::Duplicate, t.path);
        }
    }
    Ok((key, k + 1))
}

fn write_object(members: &BTreeMap<String, Vec<u8>>, out: &mut Vec<u8>) {
    out.push(b'{');
    for (n, (k, v)) in members.iter().enumerate() {
        if n > 0 {
            out.push(b',');
        }
        write_str(k, out);
        out.push(b':');
        out.extend_from_slice(v);
    }
    out.push(b'}');
}

/// What to do after a value completes inside the top frame.
enum Step {
    /// Another member/element follows; its value starts at the index.
    Next(usize),
    /// The top container closed at the index (just past `}` / `]`).
    Close(usize),
}

/// Re-encodes the value at `b[i]` canonically into `out`; returns the index after it.
/// With `track`, duplicate keys inside the value are reported relative to `track.path`.
pub(crate) fn canonical_value(
    b: &[u8],
    i: usize,
    out: &mut Vec<u8>,
    mut track: Option<Track<'_>>,
) -> Result<usize, usize> {
    let mut stack: Vec<Frame> = Vec::new();
    let mut i = i;
    'value: loop {
        i = skip_ws(b, i);
        match b.get(i) {
            Some(&open @ (b'{' | b'[')) => {
                if stack.len() >= MAX_CANON_DEPTH {
                    return Err(i);
                }
                let j = skip_ws(b, i + 1);
                let close = if open == b'{' { b'}' } else { b']' };
                if b.get(j) == Some(&close) {
                    target(&mut stack, out).extend_from_slice(&[open, close]);
                    i = j + 1;
                } else {
                    let path_len = track.as_ref().map_or(0, |t| t.path.len());
                    if open == b'{' {
                        let members = BTreeMap::new();
                        let (key, after) = member_key(b, j, &members, &mut track)?;
                        stack.push(Frame::Obj {
                            members,
                            key,
                            val: Vec::new(),
                            path_len,
                        });
                        i = after;
                    } else {
                        if let Some(t) = &mut track {
                            push_index(t.path, 0);
                        }
                        stack.push(Frame::Arr {
                            buf: vec![b'['],
                            n: 0,
                            path_len,
                        });
                        i = j;
                    }
                    continue 'value;
                }
            }
            Some(b'"') => {
                let (end, _) = skip_string(b, i)?;
                let mut s = String::new();
                unescape(&b[i + 1..end - 1], &mut s);
                write_str(&s, target(&mut stack, out));
                i = end;
            }
            Some(b't') if b[i..].starts_with(b"true") => {
                target(&mut stack, out).extend_from_slice(b"true");
                i += 4;
            }
            Some(b'f') if b[i..].starts_with(b"false") => {
                target(&mut stack, out).extend_from_slice(b"false");
                i += 5;
            }
            Some(b'n') if b[i..].starts_with(b"null") => {
                target(&mut stack, out).extend_from_slice(b"null");
                i += 4;
            }
            Some(b'-' | b'0'..=b'9') => {
                let (end, int) = skip_number(b, i)?;
                let lit = std::str::from_utf8(&b[i..end]).map_err(|_| i)?;
                let dst = target(&mut stack, out);
                match (int, lit.parse::<i64>()) {
                    (true, Ok(v)) => {
                        let mut buf = [0u8; 20];
                        dst.extend_from_slice(super::itoa_i64(v, &mut buf));
                    }
                    // `PreserveInts` falls back to `float64`; out-of-range is an error.
                    _ => go_float(lit.parse::<f64>().map_err(|_| i)?, dst).map_err(|_| i)?,
                }
                i = end;
            }
            _ => return Err(i),
        }
        // A value just completed: advance to the next member/element or close containers.
        loop {
            i = skip_ws(b, i);
            let step = match stack.last_mut() {
                None => return Ok(i),
                Some(Frame::Obj {
                    members,
                    key,
                    val,
                    path_len,
                }) => {
                    members.insert(std::mem::take(key), std::mem::take(val));
                    if let Some(t) = &mut track {
                        t.path.truncate(*path_len);
                    }
                    match b.get(i) {
                        Some(b',') => {
                            let (k, after) = member_key(b, i + 1, members, &mut track)?;
                            *key = k;
                            Step::Next(after)
                        }
                        Some(b'}') => Step::Close(i + 1),
                        _ => return Err(i),
                    }
                }
                Some(Frame::Arr { buf, n, path_len }) => {
                    if let Some(t) = &mut track {
                        t.path.truncate(*path_len);
                    }
                    match b.get(i) {
                        Some(b',') => {
                            buf.push(b',');
                            *n += 1;
                            if let Some(t) = &mut track {
                                push_index(t.path, *n);
                            }
                            Step::Next(i + 1)
                        }
                        Some(b']') => {
                            buf.push(b']');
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
                    match stack.pop() {
                        Some(Frame::Obj { members, .. }) => {
                            write_object(&members, target(&mut stack, out));
                        }
                        Some(Frame::Arr { buf, .. }) => {
                            target(&mut stack, out).extend_from_slice(&buf);
                        }
                        None => unreachable!("closed a frame that was just inspected"),
                    }
                }
            }
        }
    }
}

/// Go `encoding/json` float64 formatting: shortest round-trip digits, `%f` style unless
/// `|f| < 1e-6 || |f| >= 1e21`, then `%e` with `e-07` cleaned to `e-7` and `e+21` kept.
/// NaN and ±Inf are rejected (Go: `UnsupportedValueError`) instead of emitting invalid JSON.
pub fn go_float(f: f64, out: &mut Vec<u8>) -> Result<(), EncodeError> {
    if !f.is_finite() {
        return Err(EncodeError::UnsupportedFloat);
    }
    let abs = f.abs();
    if abs != 0.0 && !(1e-6..1e21).contains(&abs) {
        let s = format!("{f:e}");
        match s.split_once('e') {
            Some((mant, exp)) if !exp.starts_with('-') => {
                let _ = write!(
                    out,
                    "{mant}e+{}",
                    if exp.len() == 1 {
                        format!("0{exp}")
                    } else {
                        exp.to_owned()
                    }
                );
            }
            _ => out.extend_from_slice(s.as_bytes()),
        }
    } else {
        let _ = write!(out, "{f}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn try_canon(s: &str) -> Result<String, usize> {
        let mut out = Vec::new();
        let end = canonical_value(s.as_bytes(), 0, &mut out, None)?;
        assert_eq!(skip_ws(s.as_bytes(), end), s.len());
        Ok(String::from_utf8(out).unwrap())
    }

    fn canon(s: &str) -> String {
        try_canon(s).unwrap()
    }

    fn tracked(s: &str, base: &str) -> (String, Vec<String>) {
        let mut out = Vec::new();
        let mut path = base.to_owned();
        let mut issues = Issues::default();
        canonical_value(
            s.as_bytes(),
            0,
            &mut out,
            Some(Track {
                path: &mut path,
                issues: &mut issues,
            }),
        )
        .unwrap();
        assert_eq!(path, base, "path restored");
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
                    let mut path = String::new();
                    let mut issues = Issues::default();
                    let end = canonical_value(
                        doc.as_bytes(),
                        0,
                        &mut out,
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
}
