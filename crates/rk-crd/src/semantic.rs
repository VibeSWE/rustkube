//! Semantic equality of CRD schemas and raw JSON values, as upstream decides
//! whether a version's schema (or a CRD's spec) changed on an update.
//!
//! Upstream v1.37.3 decodes every raw JSON value (`default`, `example`, `enum`
//! members) into a Go `interface{}` when it converts a v1 CRD to the internal
//! type (`pkg/apis/apiextensions/v1/conversion.go:26,58-70` with
//! `k8s.io/apimachinery/pkg/util/json`, whose `json.go:42-47` calls
//! `UnmarshalCaseSensitivePreserveInts`). `sigs.k8s.io/json` then keeps a
//! number token without a `.` that fits a signed 64-bit integer as `int64`
//! and parses every other number as `float64`
//! (`internal/golang/encoding/json/decode.go:923-941`, `convertNumber`);
//! objects become key-order-free maps and duplicate keys keep the last value.
//! `findVersionsWithUnchangedSchemas`
//! (`pkg/apis/apiextensions/validation/validation.go:203-218`) and the
//! strategy's generation check (`pkg/registry/customresourcedefinition/strategy.go:91-107`)
//! compare the internal values with `apiequality.Semantic.DeepEqual`, which
//! checks the concrete type, so `1` (`int64`) and `1.0` (`float64`) differ,
//! `1.0` and `1e0` (both `float64`) are equal, and `9007199254740992` and
//! `9007199254740993` (distinct `int64`s) differ. It also treats a nil map
//! like an empty one. The wire types keep the raw bytes, so `[1, 2]` and
//! `[1,2]` differ there. These helpers compare them the upstream way without
//! rewriting anything that is stored.

use std::collections::BTreeMap;

use rk_api_apiextensions::{
    CustomResourceDefinitionSpec, CustomResourceValidation, JSONSchemaProps,
};
use rk_api_meta::wellknown::Json;

/// Nesting beyond this compares byte for byte (upstream's decoder allows
/// 10 000 levels; anything this deep is never a realistic schema value, and
/// unequal bytes only ever select the stricter path).
const MAX_DEPTH: usize = 512;

/// A decoded JSON value with Go's `UnmarshalCaseSensitivePreserveInts`
/// number types. The derived `==` is `reflect.DeepEqual` on the decoded
/// value: the variant (concrete type) first, then `==` on the payload (so
/// `-0.0 == 0.0`; a `NaN` cannot occur, as only finite numbers parse).
#[derive(Debug, PartialEq)]
enum Decoded {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<Decoded>),
    Obj(BTreeMap<String, Decoded>),
}

/// Decodes one JSON document the way upstream does, or `None` where Go's
/// decoder fails (bad syntax, trailing data, invalid UTF-8, a number that
/// overflows `float64`) or nesting exceeds [`MAX_DEPTH`].
fn decode(raw: &[u8]) -> Option<Decoded> {
    let text = core::str::from_utf8(raw).ok()?;
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
    };
    let v = p.value(0)?;
    p.ws();
    (p.i == p.s.len()).then_some(v)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn lit(&mut self, word: &[u8], v: Decoded) -> Option<Decoded> {
        let end = self.i.checked_add(word.len())?;
        (self.s.get(self.i..end)? == word).then(|| {
            self.i = end;
            v
        })
    }

    fn value(&mut self, depth: usize) -> Option<Decoded> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.ws();
        match self.peek()? {
            b'n' => self.lit(b"null", Decoded::Null),
            b't' => self.lit(b"true", Decoded::Bool(true)),
            b'f' => self.lit(b"false", Decoded::Bool(false)),
            b'"' => self.string().map(Decoded::Str),
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Some(Decoded::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek()? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Some(Decoded::Arr(items));
                        }
                        _ => return None,
                    }
                }
            }
            b'{' => {
                self.i += 1;
                let mut map = BTreeMap::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Some(Decoded::Obj(map));
                }
                loop {
                    self.ws();
                    if self.peek()? != b'"' {
                        return None;
                    }
                    let key = self.string()?;
                    self.ws();
                    if self.peek()? != b':' {
                        return None;
                    }
                    self.i += 1;
                    // Go assigns map entries in order: the last duplicate wins.
                    map.insert(key, self.value(depth + 1)?);
                    self.ws();
                    match self.peek()? {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Some(Decoded::Obj(map));
                        }
                        _ => return None,
                    }
                }
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - start
    }

    /// `convertNumber` with `preserveInts`: a token without `.` that
    /// `strconv.ParseInt(s, 10, 64)` accepts is `int64` (so `-0` is `0`
    /// and `1e0` is not an integer); everything else is `ParseFloat`, which
    /// fails the decode when out of range.
    fn number(&mut self) -> Option<Decoded> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek()? {
            b'0' => self.i += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        let mut dot = false;
        if self.peek() == Some(b'.') {
            self.i += 1;
            dot = true;
            if self.digits() == 0 {
                return None;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return None;
            }
        }
        let token = core::str::from_utf8(self.s.get(start..self.i)?).ok()?;
        if !dot {
            if let Ok(i) = token.parse::<i64>() {
                return Some(Decoded::Int(i));
            }
        }
        token
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map(Decoded::Float)
    }

    fn hex4(&self, at: usize) -> Option<u32> {
        let h = self.s.get(at..at.checked_add(4)?)?;
        if !h.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        u32::from_str_radix(core::str::from_utf8(h).ok()?, 16).ok()
    }

    /// A string token (`unquote`): escapes decoded, an unpaired surrogate
    /// becomes U+FFFD as in Go.
    fn string(&mut self) -> Option<String> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let start = self.i;
            while matches!(self.peek(), Some(c) if c != b'"' && c != b'\\' && c >= 0x20) {
                self.i += 1;
            }
            // The input is valid UTF-8 and the run stops at ASCII bytes.
            out.push_str(core::str::from_utf8(self.s.get(start..self.i)?).ok()?);
            match self.peek()? {
                b'"' => {
                    self.i += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.i += 1;
                    let c = self.peek()?;
                    self.i += 1;
                    match c {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4(self.i)?;
                            self.i += 4;
                            let ch = if (0xD800..0xDC00).contains(&hi)
                                && self.s.get(self.i..self.i + 2) == Some(&b"\\u"[..])
                            {
                                match self.hex4(self.i + 2) {
                                    Some(lo @ 0xDC00..=0xDFFF) => {
                                        self.i += 6;
                                        char::from_u32(
                                            0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00),
                                        )
                                    }
                                    _ => None,
                                }
                            } else {
                                char::from_u32(hi)
                            };
                            out.push(ch.unwrap_or('\u{FFFD}'));
                        }
                        _ => return None,
                    }
                }
                _ => return None, // a control character
            }
        }
    }
}

/// Whether two raw JSON documents decode to the same value the way upstream's
/// `UnmarshalCaseSensitivePreserveInts` into `interface{}` plus
/// `reflect.DeepEqual` sees them (see the module docs): object keys in any
/// order and whitespace are not changes; `int64` and `float64` never compare
/// equal, integers compare exactly. Bytes that do not decode compare byte for
/// byte.
#[must_use]
pub fn json_semantically_equal(a: &[u8], b: &[u8]) -> bool {
    match (decode(a), decode(b)) {
        (Some(x), Some(y)) => x == y,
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

/// Strategy `PrepareForUpdate` (`strategy.go:91-107`): whether two CRD specs
/// are `Semantic.DeepEqual` once converted to the internal type, so a
/// formatting-only edit of a schema's JSON values keeps the generation.
/// Every other spec field compares with [`rk_api_meta::semantic_eq`].
#[must_use]
pub fn crd_specs_semantically_equal(
    a: &CustomResourceDefinitionSpec,
    b: &CustomResourceDefinitionSpec,
) -> bool {
    let norm = |s: &CustomResourceDefinitionSpec| {
        let mut s = s.clone();
        for v in s.versions.iter_mut().flatten() {
            if let Some(p) = v
                .schema
                .as_deref_mut()
                .and_then(|v| v.open_api_v3_schema.as_deref_mut())
            {
                normalize(p);
            }
        }
        s
    };
    rk_api_meta::semantic_eq(&norm(a), &norm(b))
}

/// Canonical bytes for a raw JSON value, equal exactly when the decoded
/// values are (see [`Decoded`]). They only feed the comparison above and are
/// not JSON (a `float64` is `F` plus its bit pattern). `None` for a literal
/// `null`; bytes that do not decode are kept behind a prefix no canonical
/// value starts with.
fn canonical(raw: &[u8]) -> Option<Vec<u8>> {
    let Some(v) = decode(raw) else {
        let mut out = b"\0raw:".to_vec();
        out.extend_from_slice(raw);
        return Some(out);
    };
    if matches!(v, Decoded::Null) {
        return None;
    }
    let mut out = String::new();
    write_canonical(&v, &mut out);
    Some(out.into_bytes())
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                out.push_str("\\u00");
                for d in [u32::from(c) >> 4, u32::from(c) & 0xf] {
                    out.extend(char::from_digit(d, 16));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_canonical(v: &Decoded, out: &mut String) {
    match v {
        Decoded::Null => out.push_str("null"),
        Decoded::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Decoded::Int(i) => out.push_str(&i.to_string()),
        Decoded::Float(f) => {
            out.push('F');
            // `==` makes both zeros one value.
            let bits = if f.to_bits() << 1 == 0 {
                0
            } else {
                f.to_bits()
            };
            out.push_str(&bits.to_string());
        }
        Decoded::Str(s) => write_str(s, out),
        Decoded::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Decoded::Obj(map) => {
            out.push('{');
            for (i, (k, item)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(k, out);
                out.push(':');
                write_canonical(item, out);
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
        let spaced = r#"{"type":"object","properties":{"e":{"enum":[ "x" , "y" ],"type":"string"},"o":{"default":{ "b": {"c": [1e0]}, "a": 1 },"type":"object"},"a":{"default":[1, 2],"items":{"type":"integer"},"type":"array"}}}"#;
        assert!(
            same(base, spaced),
            "spacing, key order and 1.0 vs 1e0 (both float64) are not changes"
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
            base.replace("[1,2]", "[1.0,2]"),
            base.replace("[1.0]", "[1]"),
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
        // int64 vs float64 and exact int64 across every raw JSON value.
        let with =
            |v: &str| format!(r#"{{"type":"integer","default":{v},"example":{v},"enum":[{v}]}}"#);
        for &(a, b, eq) in NUMBER_CASES {
            assert_eq!(same(&with(a), &with(b)), eq, "schema: {a} vs {b}");
        }
    }

    /// `(a, b, equal)` under `UnmarshalCaseSensitivePreserveInts` +
    /// `reflect.DeepEqual`.
    const NUMBER_CASES: &[(&str, &str, bool)] = &[
        ("1", "1.0", false),
        ("1", "1e0", false),
        ("1.0", "1e0", true),
        // An exponent token has no '.' but fails `ParseInt`: float64.
        ("1000", "1e3", false),
        ("2", "2E0", false),
        ("1000.0", "1e3", true),
        ("1e3", "1E+3", true),
        ("1.0", "10e-1", true),
        ("-0", "0", true),
        ("-0.0", "0.0", true),
        ("0", "0.0", false),
        ("9007199254740992", "9007199254740993", false),
        ("9007199254740993", "9007199254740993", true),
        ("9007199254740992.0", "9007199254740993.0", true),
        ("9223372036854775807", "9223372036854775806", false),
        ("9223372036854775807", "9223372036854775807", true),
        ("-9223372036854775808", "-9223372036854775807", false),
        ("-9223372036854775808", "-9223372036854775808", true),
        // Out of int64 range: float64, both round to 2^63.
        ("9223372036854775808", "9223372036854775809", true),
        ("9223372036854775808", "9223372036854775808.0", true),
        ("9223372036854775808", "9.223372036854775808e18", true),
        ("9223372036854775808", "9223372036854775807", false),
        ("-9223372036854775809", "-9223372036854775808", false),
        ("1.5", "1.50", true),
        ("1.5", "1.25", false),
    ];

    #[test]
    fn f320_r4_json_equality_preserves_int64_like_upstream() {
        for &(a, b, eq) in NUMBER_CASES {
            assert_eq!(
                json_semantically_equal(a.as_bytes(), b.as_bytes()),
                eq,
                "json: {a} vs {b}"
            );
            let (wa, wb) = (
                format!(r#"{{"k":[{a}, 2]}}"#),
                format!(r#"{{ "k" : [{b},2] }}"#),
            );
            assert_eq!(
                json_semantically_equal(wa.as_bytes(), wb.as_bytes()),
                eq,
                "nested json: {a} vs {b}"
            );
        }
        assert!(json_semantically_equal(
            b"{\"a\": [1, 2.0], \"b\": {}}",
            b"{\"b\":{},\"a\":[1,2.0]}"
        ));
        assert!(!json_semantically_equal(
            b"{\"a\": [1, 2.0]}",
            b"{\"a\":[1.0,2]}"
        ));
        assert!(!json_semantically_equal(b"[1]", b"[\"1\"]"));
        // The last duplicate key wins, as in Go's map decode.
        assert!(json_semantically_equal(b"{\"a\":1,\"a\":2}", b"{\"a\":2}"));
        // Escapes decode; an unpaired surrogate is U+FFFD.
        assert!(json_semantically_equal(
            b"\"\\u00e9\\/\"",
            "\"\u{e9}/\"".as_bytes()
        ));
        assert!(json_semantically_equal(
            b"\"\\ud83d\\ude00\"",
            "\"\u{1F600}\"".as_bytes()
        ));
        assert!(json_semantically_equal(
            b"\"\\ud800x\"",
            "\"\u{FFFD}x\"".as_bytes()
        ));
        assert!(!json_semantically_equal(b"\"a\\u000ab\"", b"\"a\\u000bb\""));
        // Not decodable: byte for byte (Go fails these decodes).
        for bad in [
            &b"{bad"[..],
            b"1e400",
            b"01",
            b"1.",
            b"+1",
            b"[1,]",
            b"\"\\u+abc\"",
            b"1 2",
        ] {
            assert!(json_semantically_equal(bad, bad));
            let mut spaced = bad.to_vec();
            spaced.push(b' ');
            assert!(!json_semantically_equal(bad, &spaced));
            assert!(decode(bad).is_none(), "{}", String::from_utf8_lossy(bad));
        }
        assert!(!json_semantically_equal(b"{bad", b"{bad "));
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 2), "]".repeat(MAX_DEPTH + 2));
        assert!(decode(deep.as_bytes()).is_none());
        assert!(json_semantically_equal(deep.as_bytes(), deep.as_bytes()));
    }

    #[test]
    fn f320_r4_canonical_bytes_match_decoded_equality() {
        let pool = [
            "1",
            "1.0",
            "1e0",
            "-0",
            "0",
            "0.0",
            "-0.0",
            "9007199254740992",
            "9007199254740993",
            "9223372036854775808",
            "9223372036854775809",
            "\"1\"",
            "\"F1\"",
            "null",
            "true",
            "[1,2]",
            "[1, 2]",
            "{\"a\":1,\"b\":2}",
            "{\"b\":2, \"a\":1}",
            "{bad",
            "\"\\u0001\"",
            "\"\\u0002\"",
        ];
        for a in pool {
            for b in pool {
                assert_eq!(
                    canonical(a.as_bytes()) == canonical(b.as_bytes()),
                    json_semantically_equal(a.as_bytes(), b.as_bytes()),
                    "{a} vs {b}"
                );
            }
        }
    }
}
