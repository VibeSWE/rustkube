//! Semantic equality of CRD schemas and raw JSON values, as upstream decides
//! whether a version's schema changed on an update.
//!
//! Upstream v1.37.3 decodes every raw JSON value (`default`, `example`, `enum`
//! members) into a Go `interface{}` when it converts a v1 CRD to the internal
//! type (`pkg/apis/apiextensions/v1/conversion.go:58-70`, `json.Unmarshal`, so
//! numbers become `float64` and objects become key-order-free maps). Then
//! `findVersionsWithUnchangedSchemas` compares the internal schemas with
//! `apiequality.Semantic.DeepEqual`
//! (`pkg/apis/apiextensions/validation/validation.go:203-218`), which also
//! treats a nil map like an empty one. The wire types keep the raw bytes, so
//! `[1, 2]` and `[1,2]` differ there. These helpers compare them the upstream
//! way without rewriting anything that is stored.

use rk_api_apiextensions::{CustomResourceValidation, JSONSchemaProps};
use rk_api_meta::wellknown::Json;
use serde_json::Value;

/// Whether two raw JSON documents decode to the same value the way Go's
/// `json.Unmarshal` into `interface{}` plus `reflect.DeepEqual` sees them:
/// numbers compare as `float64`, object keys in any order. Bytes that do not
/// parse compare byte for byte.
#[must_use]
pub fn json_semantically_equal(a: &[u8], b: &[u8]) -> bool {
    match (
        serde_json::from_slice::<Value>(a),
        serde_json::from_slice::<Value>(b),
    ) {
        (Ok(x), Ok(y)) => value_eq(&x, &y),
        _ => a == b,
    }
}

/// Whether two version schemas are unchanged in upstream's sense (see the
/// module docs). Neither input is modified.
#[must_use]
pub fn schemas_semantically_equal(
    a: Option<&CustomResourceValidation>,
    b: Option<&CustomResourceValidation>,
) -> bool {
    let norm = |v: Option<&CustomResourceValidation>| {
        v.and_then(|v| v.open_api_v3_schema.as_deref()).map(|p| {
            let mut p = p.clone();
            normalize(&mut p);
            p
        })
    };
    norm(a) == norm(b)
}

#[allow(clippy::float_cmp)] // Go's `reflect.DeepEqual` compares `float64` with `==`.
fn value_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| value_eq(p, q))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| value_eq(v, w)))
        }
        _ => a == b,
    }
}

/// Canonical bytes for a raw JSON value: sorted keys, numbers as `float64`.
/// `None` for a literal `null`; unparsable bytes are kept as they are.
fn canonical(raw: &[u8]) -> Option<Vec<u8>> {
    let Ok(v) = serde_json::from_slice::<Value>(raw) else {
        return Some(raw.to_vec());
    };
    if v.is_null() {
        return None;
    }
    let mut out = String::new();
    write_canonical(&v, &mut out);
    Some(out.into_bytes())
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => match n.as_f64() {
            // Both zeros are one value under `==`.
            Some(f) if f.to_bits() << 1 == 0 => out.push('0'),
            Some(f) => out.push_str(&f.to_string()),
            None => out.push_str(&n.to_string()),
        },
        Value::String(s) => out.push_str(&Value::String(s.clone()).to_string()),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                if let Some(item) = map.get(k) {
                    write_canonical(item, out);
                }
            }
            out.push('}');
        }
    }
}

/// `default` / `example`: a literal `null` is no value (`JSON` decodes it to a
/// nil pointer upstream).
fn canonical_optional(j: &mut Option<Json>) {
    *j = j
        .as_ref()
        .and_then(Json::raw)
        .and_then(canonical)
        .map(Json::new);
}

fn normalize(p: &mut JSONSchemaProps) {
    canonical_optional(&mut p.default);
    canonical_optional(&mut p.example);
    for e in &mut p.enum_ {
        if let Some(raw) = e.raw() {
            *e = Json::new(canonical(raw).unwrap_or_else(|| b"null".to_vec()));
        }
    }
    if let Some(items) = p.items.as_deref_mut() {
        if let Some(s) = items.schema.as_deref_mut() {
            normalize(s);
        }
        items.json_schemas.iter_mut().for_each(normalize);
    }
    p.all_of.iter_mut().for_each(normalize);
    p.one_of.iter_mut().for_each(normalize);
    p.any_of.iter_mut().for_each(normalize);
    if let Some(s) = p.not.as_deref_mut() {
        normalize(s);
    }
    for or_bool in [
        p.additional_properties.as_deref_mut(),
        p.additional_items.as_deref_mut(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(s) = or_bool.schema.as_deref_mut() {
            normalize(s);
        }
    }
    for map in [
        &mut p.properties,
        &mut p.pattern_properties,
        &mut p.definitions,
    ] {
        // Semantic.DeepEqual: a nil map equals an empty one.
        if map
            .as_ref()
            .is_some_and(std::collections::BTreeMap::is_empty)
        {
            *map = None;
        }
        map.iter_mut()
            .flat_map(|m| m.values_mut())
            .for_each(normalize);
    }
    if p.dependencies
        .as_ref()
        .is_some_and(std::collections::BTreeMap::is_empty)
    {
        p.dependencies = None;
    }
    for dep in p.dependencies.iter_mut().flat_map(|m| m.values_mut()) {
        if let Some(s) = dep.schema.as_deref_mut() {
            normalize(s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema(json: &str) -> CustomResourceValidation {
        let raw = format!(r#"{{"openAPIV3Schema":{json}}}"#);
        let mut w = Vec::new();
        rk_wire::decode_json(raw.as_bytes(), &rk_wire::DecodeOptions::default(), &mut w).unwrap()
    }

    #[test]
    fn f320_r3_schema_equality_decodes_json_values_like_upstream() {
        let same =
            |a: &str, b: &str| schemas_semantically_equal(Some(&schema(a)), Some(&schema(b)));
        let base = r#"{"type":"object","properties":{"a":{"type":"array","items":{"type":"integer"},"default":[1,2]},"o":{"type":"object","default":{"a":1,"b":{"c":[1.0]}}},"e":{"type":"string","enum":["x",  "y"]}}}"#;
        let spaced = r#"{"type":"object","properties":{"e":{"enum":[ "x" , "y" ],"type":"string"},"o":{"default":{ "b": {"c": [1]}, "a": 1.0 },"type":"object"},"a":{"default":[1, 2],"items":{"type":"integer"},"type":"array"}}}"#;
        assert!(
            same(base, spaced),
            "spacing, key order and 1 vs 1.0 are not changes"
        );
        assert!(same(
            r#"{"type":"string","default":null}"#,
            r#"{"type":"string"}"#
        ));
        assert!(same(
            r#"{"type":"object","properties":{}}"#,
            r#"{"type":"object"}"#
        ));
        for changed in [
            base.replace("[1,2]", "[1,3]"),
            base.replace("[1,2]", "[2,1]"),
            base.replace(r#""a":1,"#, r#""a":"1","#),
            base.replace(r#""y"]"#, r#""y","z"]"#),
            base.replace(r#""type":"integer""#, r#""type":"number""#),
        ] {
            assert!(!same(base, &changed), "a real change: {changed}");
        }
        assert!(!same(
            r#"{"type":"string","default":"x"}"#,
            r#"{"type":"string"}"#
        ));
        assert!(json_semantically_equal(
            b"{\"a\": [1, 2.0]}",
            b"{\"a\":[1.0,2]}"
        ));
        assert!(!json_semantically_equal(b"[1]", b"[\"1\"]"));
        assert!(json_semantically_equal(b"{bad", b"{bad"));
        assert!(!json_semantically_equal(b"{bad", b"{bad "));
    }
}
