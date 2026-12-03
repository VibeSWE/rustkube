//! Canonical re-encoding of preserved unknown JSON values, matching what kube-apiserver emits
//! for unstructured (`map[string]interface{}`) content: keys sorted bytewise, last duplicate
//! wins, integer literals that fit `int64` kept, every other number re-formatted from
//! `float64` with Go's `encoding/json` rules, strings re-escaped HTML-safe.

use std::io::Write as _;

use super::de::unescape;
use super::scan::{skip_number, skip_string, skip_ws};
use super::ser::write_str;

/// Recursion cap for canonicalization (Go allows 10000 levels; we refuse deeper documents
/// instead of risking a 512 KiB worker stack).
pub const MAX_CANON_DEPTH: usize = 512;

/// Re-encodes the value at `b[i]` canonically into `out`; returns the index after it.
pub(crate) fn canonical_value(
    b: &[u8],
    i: usize,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<usize, usize> {
    let i = skip_ws(b, i);
    if depth > MAX_CANON_DEPTH {
        return Err(i);
    }
    match b.get(i) {
        Some(b'{') => {
            let mut members: Vec<(String, Vec<u8>)> = Vec::new();
            let mut j = skip_ws(b, i + 1);
            if b.get(j) == Some(&b'}') {
                out.extend_from_slice(b"{}");
                return Ok(j + 1);
            }
            loop {
                j = skip_ws(b, j);
                if b.get(j) != Some(&b'"') {
                    return Err(j);
                }
                let (end, _) = skip_string(b, j)?;
                let mut key = String::new();
                unescape(&b[j + 1..end - 1], &mut key);
                j = skip_ws(b, end);
                if b.get(j) != Some(&b':') {
                    return Err(j);
                }
                let mut v = Vec::new();
                j = canonical_value(b, j + 1, &mut v, depth + 1)?;
                match members.iter_mut().find(|(k, _)| *k == key) {
                    Some(slot) => slot.1 = v,
                    None => members.push((key, v)),
                }
                j = skip_ws(b, j);
                match b.get(j) {
                    Some(b',') => j += 1,
                    Some(b'}') => break,
                    _ => return Err(j),
                }
            }
            members.sort_by(|a, b| a.0.cmp(&b.0));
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
            Ok(j + 1)
        }
        Some(b'[') => {
            let mut j = skip_ws(b, i + 1);
            out.push(b'[');
            if b.get(j) == Some(&b']') {
                out.push(b']');
                return Ok(j + 1);
            }
            let mut first = true;
            loop {
                if !first {
                    out.push(b',');
                }
                first = false;
                j = skip_ws(b, canonical_value(b, j, out, depth + 1)?);
                match b.get(j) {
                    Some(b',') => j += 1,
                    Some(b']') => break,
                    _ => return Err(j),
                }
            }
            out.push(b']');
            Ok(j + 1)
        }
        Some(b'"') => {
            let (end, _) = skip_string(b, i)?;
            let mut s = String::new();
            unescape(&b[i + 1..end - 1], &mut s);
            write_str(&s, out);
            Ok(end)
        }
        Some(b't') if b[i..].starts_with(b"true") => {
            out.extend_from_slice(b"true");
            Ok(i + 4)
        }
        Some(b'f') if b[i..].starts_with(b"false") => {
            out.extend_from_slice(b"false");
            Ok(i + 5)
        }
        Some(b'n') if b[i..].starts_with(b"null") => {
            out.extend_from_slice(b"null");
            Ok(i + 4)
        }
        Some(b'-' | b'0'..=b'9') => {
            let (end, int) = skip_number(b, i)?;
            let lit = std::str::from_utf8(&b[i..end]).map_err(|_| i)?;
            match (int, lit.parse::<i64>()) {
                (true, Ok(v)) => {
                    let mut buf = [0u8; 20];
                    out.extend_from_slice(super::itoa_i64(v, &mut buf));
                }
                _ => go_float(lit.parse::<f64>().map_err(|_| i)?, out),
            }
            Ok(end)
        }
        _ => Err(i),
    }
}

/// Go `encoding/json` float64 formatting: shortest round-trip digits, `%f` style unless
/// `|f| < 1e-6 || |f| >= 1e21`, then `%e` with `e-07` cleaned to `e-7` and `e+21` kept.
pub fn go_float(f: f64, out: &mut Vec<u8>) {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(s: &str) -> String {
        let mut out = Vec::new();
        let end = canonical_value(s.as_bytes(), 0, &mut out, 0).unwrap();
        assert_eq!(skip_ws(s.as_bytes(), end), s.len());
        String::from_utf8(out).unwrap()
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
    }
}
