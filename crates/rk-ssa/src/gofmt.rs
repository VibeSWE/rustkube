//! Go `fmt` renderings used verbatim in upstream `strategicpatch` /
//! `mergepatch` error messages (`%v` of `map[string]interface{}` values,
//! `%q`, `reflect.Kind` names), so `PatchError::detail` matches the text a
//! real `kube-apiserver` returns.

use std::fmt::{self, Write as _};

use rk_dyndoc::{DynNode, ValueKind, ValueRef};

use crate::ov::{Ov, Scalar};

/// Deepest level rendered before eliding with `...`.
const MAX_FMT_DEPTH: usize = 32;

/// `reflect.TypeOf(v).Kind().String()` for an unstructured JSON value.
pub(crate) const fn go_kind(k: ValueKind) -> &'static str {
    match k {
        ValueKind::Object => "map",
        ValueKind::Array => "slice",
        ValueKind::String => "string",
        ValueKind::Integer => "int64",
        ValueKind::Float => "float64",
        ValueKind::Bool => "bool",
        ValueKind::Null => "invalid",
    }
}

/// `encoding/json` type name used in `json: cannot unmarshal <x> into ...`.
pub(crate) const fn json_kind(k: ValueKind) -> &'static str {
    match k {
        ValueKind::Object => "object",
        ValueKind::Array => "array",
        ValueKind::String => "string",
        ValueKind::Integer | ValueKind::Float => "number",
        ValueKind::Bool => "bool",
        ValueKind::Null => "null",
    }
}

/// Go `%q` of an ASCII-printable-or-escaped string.
pub(crate) fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {
                if write!(out, "\\u{:04x}", u32::from(c)).is_err() {
                    out.push('?');
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Go `%v` of a `float64` (`strconv` `'g'`, shortest, exponent threshold 6).
fn go_float(out: &mut String, f: f64) -> fmt::Result {
    if f.to_bits() << 1 == 0 {
        return out.write_str(if f.is_sign_negative() { "-0" } else { "0" });
    }
    let sci = format!("{f:e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if (-4..6).contains(&exp) {
        return write!(out, "{f}");
    }
    let sign = if exp < 0 { '-' } else { '+' };
    write!(out, "{mantissa}e{sign}{:02}", exp.unsigned_abs())
}

fn go_scalar(out: &mut String, s: Scalar<'_>) -> fmt::Result {
    match s {
        Scalar::Null => out.write_str("<nil>"),
        Scalar::Bool(b) => write!(out, "{b}"),
        Scalar::Int(i) => write!(out, "{i}"),
        Scalar::Uint(u) => write!(out, "{u}"),
        Scalar::Float(bits) => go_float(out, f64::from_bits(bits)),
        Scalar::Str(s) => out.write_str(s),
    }
}

fn fmt_val(out: &mut String, v: ValueRef<'_>, pruned: bool, depth: usize) -> fmt::Result {
    if depth > MAX_FMT_DEPTH {
        return out.write_str("...");
    }
    match v.raw() {
        DynNode::Object(_) => {
            out.write_str("map[")?;
            let mut first = true;
            for (k, c) in v.object_entries().filter(|(_, c)| !(pruned && c.is_null())) {
                if !first {
                    out.write_char(' ')?;
                }
                first = false;
                out.write_str(k)?;
                out.write_char(':')?;
                fmt_val(out, c, pruned, depth + 1)?;
            }
            out.write_char(']')
        }
        DynNode::Array(_) => {
            out.write_char('[')?;
            for (i, c) in v.array_iter().enumerate() {
                if i > 0 {
                    out.write_char(' ')?;
                }
                fmt_val(out, c, pruned, depth + 1)?;
            }
            out.write_char(']')
        }
        _ => crate::ov::scalar_of(v).map_or(Ok(()), |s| go_scalar(out, s)),
    }
}

fn fmt_ov(out: &mut String, ov: &Ov<'_>, depth: usize) -> fmt::Result {
    if depth > MAX_FMT_DEPTH {
        return out.write_str("...");
    }
    match ov {
        Ov::Ref(v) => fmt_val(out, *v, false, depth),
        Ov::Pruned(v) => fmt_val(out, *v, true, depth),
        Ov::Arr(items) => {
            out.write_char('[')?;
            for (i, c) in items.iter().enumerate() {
                if i > 0 {
                    out.write_char(' ')?;
                }
                fmt_ov(out, c, depth + 1)?;
            }
            out.write_char(']')
        }
        Ov::Obj(m) => {
            let mut sorted: Vec<_> = m.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            out.write_str("map[")?;
            for (i, (k, c)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.write_char(' ')?;
                }
                out.write_str(k)?;
                out.write_char(':')?;
                fmt_ov(out, c, depth + 1)?;
            }
            out.write_char(']')
        }
    }
}

/// Go `%v` of an unstructured value.
pub(crate) fn go_v(ov: &Ov<'_>) -> String {
    let mut s = String::new();
    if fmt_ov(&mut s, ov, 0).is_err() {
        s.clear();
    }
    s
}

/// Go `%v` of a list of unstructured values (`[a b c]`).
pub(crate) fn go_v_list(items: &[Ov<'_>]) -> String {
    let mut s = String::from("[");
    for (i, c) in items.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        if fmt_ov(&mut s, c, 1).is_err() {
            break;
        }
    }
    s.push(']');
    s
}

/// Go `%s` of an `interface{}` (`%!s(int64=5)` for non-strings).
pub(crate) fn go_s(ov: &Ov<'_>) -> String {
    match ov.scalar() {
        Some(Scalar::Str(s)) => s.to_owned(),
        _ => format!("%!s({}={})", go_type_name(ov.kind()), go_v(ov)),
    }
}

fn go_type_name(k: ValueKind) -> &'static str {
    match k {
        ValueKind::Object => "map[string]interface {}",
        ValueKind::Array => "[]interface {}",
        ValueKind::Null => "<nil>",
        other => go_kind(other),
    }
}
