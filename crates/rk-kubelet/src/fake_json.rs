//! Key scans over raw JSON patches.

use std::collections::BTreeSet;

pub(super) fn skip_ws(s: &[u8], mut i: usize) -> usize {
    while let Some(&b) = s.get(i) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        } else {
            break;
        }
    }
    i
}

pub(super) fn read_json_string(s: &[u8], i: usize) -> Option<(String, usize)> {
    if s.get(i) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut j = i + 1;
    while let Some(&b) = s.get(j) {
        if b == b'"' {
            return Some((out, j + 1));
        }
        if b == b'\\' {
            j += 1;
            let esc = *s.get(j)?;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'b' => out.push('\x08'),
                b'f' => out.push('\x0c'),
                _ => out.push(char::from(esc)),
            }
            j += 1;
        } else {
            out.push(char::from(b));
            j += 1;
        }
    }
    None
}

pub(super) fn skip_json_value(s: &[u8], i: usize) -> Option<usize> {
    let i = skip_ws(s, i);
    match *s.get(i)? {
        b'"' => read_json_string(s, i).map(|(_, next)| next),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            while let Some(&b) = s.get(j) {
                match b {
                    b'"' => {
                        let (_, next) = read_json_string(s, j)?;
                        j = next;
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        j += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        j += 1;
                        if depth == 0 {
                            return Some(j);
                        }
                    }
                    _ => j += 1,
                }
            }
            None
        }
        _ => {
            let mut j = i;
            while let Some(&b) = s.get(j) {
                if matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                    break;
                }
                j += 1;
            }
            Some(j)
        }
    }
}

pub(super) fn collect_object_keys(s: &[u8], i: usize) -> Option<(BTreeSet<String>, usize)> {
    let mut j = skip_ws(s, i);
    if s.get(j) != Some(&b'{') {
        return None;
    }
    j = skip_ws(s, j + 1);
    let mut keys = BTreeSet::new();
    if s.get(j) == Some(&b'}') {
        return Some((keys, j + 1));
    }
    loop {
        j = skip_ws(s, j);
        let (k, next) = read_json_string(s, j)?;
        j = skip_ws(s, next);
        if s.get(j) != Some(&b':') {
            return None;
        }
        j = skip_json_value(s, j + 1)?;
        keys.insert(k);
        j = skip_ws(s, j);
        match s.get(j) {
            Some(&b',') => j += 1,
            Some(&b'}') => return Some((keys, j + 1)),
            _ => return None,
        }
    }
}

pub(super) fn json_nested_object_keys(s: &[u8], parent_key: &str) -> BTreeSet<String> {
    let mut j = skip_ws(s, 0);
    if s.get(j) != Some(&b'{') {
        return BTreeSet::new();
    }
    j = skip_ws(s, j + 1);
    if s.get(j) == Some(&b'}') {
        return BTreeSet::new();
    }
    loop {
        j = skip_ws(s, j);
        let Some((k, next)) = read_json_string(s, j) else {
            return BTreeSet::new();
        };
        j = skip_ws(s, next);
        if s.get(j) != Some(&b':') {
            return BTreeSet::new();
        }
        j = skip_ws(s, j + 1);
        if k == parent_key {
            return collect_object_keys(s, j).map_or_else(BTreeSet::new, |(keys, _)| keys);
        }
        let Some(next) = skip_json_value(s, j) else {
            return BTreeSet::new();
        };
        j = skip_ws(s, next);
        match s.get(j) {
            Some(&b',') => j += 1,
            _ => return BTreeSet::new(),
        }
    }
}

pub(super) fn json_nested_object_null_keys(s: &[u8], path: &[&str]) -> BTreeSet<String> {
    let mut j = 0;
    for &key in path {
        j = skip_ws(s, j);
        if s.get(j) != Some(&b'{') {
            return BTreeSet::new();
        }
        j = skip_ws(s, j + 1);
        let mut found = None;
        while s.get(j) != Some(&b'}') {
            let Some((k, next)) = read_json_string(s, j) else {
                return BTreeSet::new();
            };
            j = skip_ws(s, next);
            if s.get(j) != Some(&b':') {
                return BTreeSet::new();
            }
            j = skip_ws(s, j + 1);
            if k == key {
                found = Some(j);
                break;
            }
            let Some(next) = skip_json_value(s, j) else {
                return BTreeSet::new();
            };
            j = skip_ws(s, next);
            match s.get(j) {
                Some(&b',') => j = skip_ws(s, j + 1),
                _ => return BTreeSet::new(),
            }
        }
        let Some(pos) = found else {
            return BTreeSet::new();
        };
        j = pos;
    }
    let mut nulls = BTreeSet::new();
    j = skip_ws(s, j);
    if s.get(j) != Some(&b'{') {
        return nulls;
    }
    j = skip_ws(s, j + 1);
    while s.get(j) != Some(&b'}') {
        let Some((k, next)) = read_json_string(s, j) else {
            return nulls;
        };
        j = skip_ws(s, next);
        if s.get(j) != Some(&b':') {
            return nulls;
        }
        j = skip_ws(s, j + 1);
        if s.get(j..j + 4) == Some(b"null") {
            nulls.insert(k);
        }
        let Some(next) = skip_json_value(s, j) else {
            return nulls;
        };
        j = skip_ws(s, next);
        match s.get(j) {
            Some(&b',') => j = skip_ws(s, j + 1),
            _ => break,
        }
    }
    nulls
}
