//! `application/yaml` wire codec (upstream `W1-yaml`).
//!
//! Kept `#[cold] #[inline(never)]` so the hot JSON / Protobuf paths in
//! [`crate::rest`] remain unaffected.

use rk_ssa::yaml::{MAX_DUPLICATE_DIAGNOSTICS, YamlLimits};
use rk_wire::FieldValidation;
use serde_json::Value;

use crate::error::{ApiError, ApiResult};

/// Converts an `application/yaml` request body to compact JSON bytes for the
/// typed / CRD decoders, propagating YAML duplicate-key diagnostics under
/// `fieldValidation=Strict` / `Warn`.
#[cold]
#[inline(never)]
pub(crate) fn yaml_to_json(
    raw: &[u8],
    fv: FieldValidation,
    warnings: &mut Vec<String>,
) -> ApiResult<Vec<u8>> {
    let limits = YamlLimits {
        max_duplicates: if fv == FieldValidation::Ignore {
            0
        } else {
            MAX_DUPLICATE_DIAGNOSTICS
        },
        ..YamlLimits::default()
    };
    let doc = rk_ssa::yaml::parse(raw, &limits).map_err(ApiError::bad_request)?;
    if !doc.duplicates.is_empty() {
        match fv {
            FieldValidation::Strict => {
                let list: Vec<String> = doc
                    .duplicates
                    .iter()
                    .map(|d| format!("duplicate field {:?}", d.key))
                    .collect();
                return Err(ApiError::bad_request(format!(
                    "strict decoding error: {}",
                    list.join(", ")
                )));
            }
            FieldValidation::Warn => {
                for d in &doc.duplicates {
                    warnings.push(format!("duplicate field {:?}", d.key));
                }
            }
            FieldValidation::Ignore => {}
        }
    }
    Ok(doc.value.to_json())
}

/// Converts a compact JSON document (encoded by `rk_wire::encode_json`) into
/// clean block YAML matching `sigs.k8s.io/yaml` (`application/yaml` responses).
#[cold]
#[inline(never)]
pub(crate) fn json_to_yaml(json: &[u8], out: &mut Vec<u8>) -> ApiResult<()> {
    let val: Value = serde_json::from_slice(json)
        .map_err(|e| ApiError::internal(format!("yaml encode json parse failed: {e}")))?;
    write_yaml_value(&val, 0, out);
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    Ok(())
}

fn write_indent(indent: usize, out: &mut Vec<u8>) {
    for _ in 0..indent {
        out.push(b' ');
    }
}

fn write_yaml_value(v: &Value, indent: usize, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => write_yaml_scalar(s, out),
        Value::Array(arr) => {
            if arr.is_empty() {
                out.extend_from_slice(b"[]");
                return;
            }
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(b'\n');
                    write_indent(indent, out);
                }
                match item {
                    Value::Object(m) if !m.is_empty() => {
                        out.extend_from_slice(b"- ");
                        write_yaml_map(m, indent + 2, out);
                    }
                    Value::Array(a) if !a.is_empty() => {
                        out.extend_from_slice(b"-\n");
                        write_indent(indent + 2, out);
                        write_yaml_value(item, indent + 2, out);
                    }
                    _ => {
                        out.extend_from_slice(b"- ");
                        write_yaml_value(item, indent + 2, out);
                    }
                }
            }
        }
        Value::Object(m) => {
            if m.is_empty() {
                out.extend_from_slice(b"{}");
                return;
            }
            write_yaml_map(m, indent, out);
        }
    }
}

fn write_yaml_map(m: &serde_json::Map<String, Value>, indent: usize, out: &mut Vec<u8>) {
    for (i, (k, v)) in m.iter().enumerate() {
        if i > 0 {
            out.push(b'\n');
            write_indent(indent, out);
        }
        write_yaml_scalar(k, out);
        match v {
            Value::Object(sub) if !sub.is_empty() => {
                out.extend_from_slice(b":\n");
                write_indent(indent + 2, out);
                write_yaml_map(sub, indent + 2, out);
            }
            Value::Array(arr) if !arr.is_empty() => {
                out.extend_from_slice(b":\n");
                write_indent(indent, out);
                write_yaml_value(v, indent, out);
            }
            _ => {
                out.extend_from_slice(b": ");
                write_yaml_value(v, indent + 2, out);
            }
        }
    }
}

fn write_yaml_scalar(s: &str, out: &mut Vec<u8>) {
    if is_safe_plain_yaml(s) {
        out.extend_from_slice(s.as_bytes());
    } else {
        // Double-quoted JSON string is always valid YAML 1.1/1.2.
        let escaped = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
        out.extend_from_slice(escaped.as_bytes());
    }
}

fn is_safe_plain_yaml(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let b = s.as_bytes();
    let first = b.first().copied().unwrap_or(0);
    let last = b.last().copied().unwrap_or(0);
    if first.is_ascii_whitespace() || last.is_ascii_whitespace() {
        return false;
    }
    // Leading indicators or digits/signs that YAML 1.1 might parse as non-string.
    if matches!(
        first,
        b'-' | b'?'
            | b':'
            | b','
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'#'
            | b'&'
            | b'*'
            | b'!'
            | b'|'
            | b'>'
            | b'\''
            | b'"'
            | b'%'
            | b'@'
            | b'`'
            | b'+'
            | b'.'
            | b'~'
            | b'0'..=b'9'
    ) {
        return false;
    }
    if matches!(
        s,
        "null"
            | "Null"
            | "NULL"
            | "true"
            | "True"
            | "TRUE"
            | "false"
            | "False"
            | "FALSE"
            | "y"
            | "Y"
            | "n"
            | "N"
            | "yes"
            | "Yes"
            | "YES"
            | "no"
            | "No"
            | "NO"
            | "on"
            | "On"
            | "ON"
            | "off"
            | "Off"
            | "OFF"
            | "<<"
    ) {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        if c < 0x20 || c == 0x7f || matches!(c, b'[' | b']' | b'{' | b'}' | b',') {
            return false;
        }
        if c == b':' && b.get(i + 1).is_none_or(|&n| n == b' ' || n == b'\t') {
            return false;
        }
        if c == b'#' && i > 0 && b.get(i - 1).is_some_and(|&p| p == b' ' || p == b'\t') {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_round_trip_and_anchor_merge() {
        let yaml = b"defaults: &d\n  app: web\nmetadata:\n  name: cm1\n  labels:\n    <<: *d\n    tier: fe\n";
        let mut w = Vec::new();
        let json = yaml_to_json(yaml, FieldValidation::Strict, &mut w).unwrap();
        assert!(w.is_empty());
        let v: Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(v["metadata"]["labels"]["app"], "web");
        assert_eq!(v["metadata"]["labels"]["tier"], "fe");

        let mut back = Vec::new();
        json_to_yaml(&json, &mut back).unwrap();
        let json2 = yaml_to_json(&back, FieldValidation::Strict, &mut w).unwrap();
        let v2: Value = serde_json::from_slice(&json2).unwrap();
        assert_eq!(v, v2);
    }

    #[test]
    fn yaml_quotes_ambiguous_strings() {
        let json = br#"{"a":"true","b":"123","c":"hello: world","d":"","e":"plain"}"#;
        let mut out = Vec::new();
        json_to_yaml(json, &mut out).unwrap();
        let mut w = Vec::new();
        let back_json = yaml_to_json(&out, FieldValidation::Strict, &mut w).unwrap();
        let v: Value = serde_json::from_slice(&back_json).unwrap();
        assert_eq!(v["a"], Value::String("true".into()));
        assert_eq!(v["b"], Value::String("123".into()));
        assert_eq!(v["c"], Value::String("hello: world".into()));
        assert_eq!(v["d"], Value::String(String::new()));
        assert_eq!(v["e"], Value::String("plain".into()));
    }
}
