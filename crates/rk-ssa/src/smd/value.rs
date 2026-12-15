//! Owned unstructured value model of the structured-merge-diff engine
//! (`sigs.k8s.io/structured-merge-diff/v6/value` equivalent).
//!
//! JSON numbers decode like `encoding/json` into `interface{}` through the
//! apimachinery unstructured converter: integers that fit `int64` stay
//! integers, everything else becomes a `float64`. Equality and ordering are
//! the upstream `value.Equals` / `value.Compare` (integers and floats compare
//! numerically; the cross-type order is number < string < bool < list < map <
//! null).

use core::cmp::Ordering;
use std::collections::BTreeMap;

use rk_dyndoc::{DynDoc, KeepAllGuide, ParseLimits, ParseScratch, ValueKind, ValueRef};

/// One unstructured value.
#[derive(Clone, Debug, Default)]
pub enum Value {
    /// `null`.
    #[default]
    Null,
    /// Boolean.
    Bool(bool),
    /// Integer (fits `int64`).
    Int(i64),
    /// Float.
    Float(f64),
    /// String.
    Str(String),
    /// List.
    List(Vec<Value>),
    /// Map (keys sorted, like `encoding/json` output).
    Map(BTreeMap<String, Value>),
}

const _: () = assert!(core::mem::size_of::<Value>() <= 32);

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        equals(self, other)
    }
}

/// `value.Equals`: numeric cross-type equality, deep structural otherwise.
#[must_use]
pub fn equals(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Int(x), Value::Int(y)) => x == y,
        #[allow(clippy::cast_precision_loss, clippy::float_cmp)]
        (Value::Float(x), Value::Int(y)) | (Value::Int(y), Value::Float(x)) => *x == *y as f64,
        #[allow(clippy::float_cmp)]
        (Value::Float(x), Value::Float(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::List(x), Value::List(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| equals(p, q))
        }
        (Value::Map(x), Value::Map(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y)
                    .all(|((ka, va), (kb, vb))| ka == kb && equals(va, vb))
        }
        _ => false,
    }
}

const fn rank(v: &Value) -> u8 {
    match v {
        Value::Int(_) | Value::Float(_) => 0,
        Value::Str(_) => 1,
        Value::Bool(_) => 2,
        Value::List(_) => 3,
        Value::Map(_) => 4,
        Value::Null => 5,
    }
}

fn float_cmp(a: f64, b: f64) -> Ordering {
    a.partial_cmp(&b).unwrap_or(Ordering::Equal)
}

/// `value.Compare`: a total order over values.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn compare(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => x.cmp(y),
        (Value::Float(x), Value::Float(y)) => float_cmp(*x, *y),
        (Value::Float(x), Value::Int(y)) => float_cmp(*x, *y as f64),
        (Value::Int(x), Value::Float(y)) => float_cmp(*x as f64, *y),
        (Value::Str(x), Value::Str(y)) => x.cmp(y),
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (Value::List(x), Value::List(y)) => {
            for (p, q) in x.iter().zip(y) {
                let c = compare(p, q);
                if c != Ordering::Equal {
                    return c;
                }
            }
            x.len().cmp(&y.len())
        }
        (Value::Map(x), Value::Map(y)) => {
            let mut xi = x.iter();
            let mut yi = y.iter();
            loop {
                match (xi.next(), yi.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some((ka, va)), Some((kb, vb))) => {
                        let c = ka.cmp(kb).then_with(|| compare(va, vb));
                        if c != Ordering::Equal {
                            return c;
                        }
                    }
                }
            }
        }
        _ => rank(a).cmp(&rank(b)),
    }
}

impl Value {
    /// `true` for `null`.
    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// The map, if this is one.
    #[must_use]
    pub const fn as_map(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    /// The mutable map, if this is one.
    pub fn as_map_mut(&mut self) -> Option<&mut BTreeMap<String, Self>> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    /// The list, if this is one.
    #[must_use]
    pub fn as_list(&self) -> Option<&[Self]> {
        match self {
            Self::List(l) => Some(l),
            _ => None,
        }
    }

    /// The string, if this is one.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Member `key` of a map.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        self.as_map()?.get(key)
    }

    /// `true` for an empty map / list (and `null`).
    #[must_use]
    pub fn is_empty_container(&self) -> bool {
        match self {
            Self::Null => true,
            Self::Map(m) => m.is_empty(),
            Self::List(l) => l.is_empty(),
            _ => false,
        }
    }

    /// Go `%T` of the unstructured form (diagnostics).
    #[must_use]
    pub const fn go_type(&self) -> &'static str {
        match self {
            Self::Null => "<nil>",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int64",
            Self::Float(_) => "float64",
            Self::Str(_) => "string",
            Self::List(_) => "[]interface {}",
            Self::Map(_) => "map[string]interface {}",
        }
    }

    /// Converts a parsed JSON node.
    #[must_use]
    pub fn from_dyn(v: ValueRef<'_>) -> Self {
        match v.kind() {
            ValueKind::Null => Self::Null,
            ValueKind::Bool => Self::Bool(v.as_bool().unwrap_or(false)),
            ValueKind::Integer => match v.as_i64() {
                Some(i) => Self::Int(i),
                #[allow(clippy::cast_precision_loss)]
                None => Self::Float(v.as_u64().map_or(0.0, |u| u as f64)),
            },
            ValueKind::Float => Self::Float(v.as_f64().unwrap_or(0.0)),
            ValueKind::String => Self::Str(v.as_str().unwrap_or("").to_owned()),
            ValueKind::Array => Self::List(v.array_iter().map(Self::from_dyn).collect()),
            ValueKind::Object => Self::Map(
                v.object_entries()
                    .map(|(k, x)| (k.to_owned(), Self::from_dyn(x)))
                    .collect(),
            ),
        }
    }

    /// Parses JSON (`limits` bound the input).
    pub fn from_json(bytes: &[u8], limits: ParseLimits) -> Result<Self, rk_dyndoc::Error> {
        let doc = DynDoc::parse_with_limits(bytes, limits)?;
        Ok(Self::from_dyn(doc.root_ref()))
    }

    /// Parses JSON reusing caller-provided `scratch` across calls.
    pub fn from_json_with_scratch(
        bytes: &[u8],
        limits: ParseLimits,
        scratch: &mut ParseScratch,
    ) -> Result<Self, rk_dyndoc::Error> {
        let mut guide = KeepAllGuide;
        let doc = DynDoc::parse_with_scratch(bytes, limits, scratch, &mut guide)?;
        Ok(Self::from_dyn(doc.root_ref()))
    }

    /// Appends the compact JSON encoding (map keys sorted, Go escaping).
    pub fn write_json(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => out.extend_from_slice(b"null"),
            Self::Bool(true) => out.extend_from_slice(b"true"),
            Self::Bool(false) => out.extend_from_slice(b"false"),
            Self::Int(i) => write_i64(*i, out),
            Self::Float(f) => rk_api_meta::write_json_float(*f, out),
            Self::Str(s) => rk_api_meta::write_json_string(s, out),
            Self::List(l) => {
                out.push(b'[');
                for (i, v) in l.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    v.write_json(out);
                }
                out.push(b']');
            }
            Self::Map(m) => {
                out.push(b'{');
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    rk_api_meta::write_json_string(k, out);
                    out.push(b':');
                    v.write_json(out);
                }
                out.push(b'}');
            }
        }
    }

    /// Compact JSON encoding.
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        self.write_json(&mut out);
        out
    }

    /// `value.ToString` (used by path rendering): strings Go-quoted.
    #[must_use]
    pub fn to_go_string(&self) -> String {
        match self {
            Self::Null => "null".to_owned(),
            Self::Bool(b) => b.to_string(),
            Self::Int(i) => i.to_string(),
            Self::Float(f) => {
                let mut o = Vec::new();
                rk_api_meta::write_json_float(*f, &mut o);
                String::from_utf8_lossy(&o).into_owned()
            }
            Self::Str(s) => crate::gofmt::go_quote(s),
            Self::List(l) => {
                let parts: Vec<String> = l.iter().map(Self::to_go_string).collect();
                format!("[{}]", parts.join(", "))
            }
            Self::Map(m) => {
                let parts: Vec<String> = m
                    .iter()
                    .map(|(k, v)| format!("{k}={}", v.to_go_string()))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
        }
    }
}

fn write_i64(n: i64, out: &mut Vec<u8>) {
    let neg = n < 0;
    let mut v = n.unsigned_abs();
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        if let Some(slot) = buf.get_mut(i) {
            *slot = b'0' + u8::try_from(v % 10).unwrap_or(0);
        }
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if neg {
        out.push(b'-');
    }
    if let Some(digits) = buf.get(i..) {
        out.extend_from_slice(digits);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_equality_and_order() {
        assert_eq!(Value::Int(1), Value::Float(1.0));
        assert_ne!(Value::Int(1), Value::Str("1".into()));
        assert_eq!(
            compare(&Value::Int(2), &Value::Str("a".into())),
            Ordering::Less
        );
        assert_eq!(compare(&Value::Null, &Value::Bool(true)), Ordering::Greater);
        assert_eq!(compare(&Value::Float(1.5), &Value::Int(2)), Ordering::Less);
    }

    #[test]
    fn json_round_trip() {
        let v = Value::from_json(
            br#"{"b":[1,2.5,"x",true,null],"a":{"c":-3}}"#,
            ParseLimits::default(),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(v.to_json()).unwrap(),
            r#"{"a":{"c":-3},"b":[1,2.5,"x",true,null]}"#
        );
    }
}
