//! Swagger 2.0 JSON → `gnostic` `openapi.v2.Document` protobuf
//! (`github.com/google/gnostic-models/openapiv2/OpenAPIv2.proto`), the
//! `application/com.github.proto-openapi.spec.v2@v1.0+protobuf` body
//! `kubectl` / client-go `OpenAPISchema()` unmarshals natively.
//!
//! Field numbers follow the generated proto (schema property order, vendor
//! extensions last); proto3 scalars are omitted at their zero value while
//! `oneof` members are always written, exactly like Go's `proto.Marshal`.
//! Vendor extensions (`x-kubernetes-*`) and `default` / `enum` / `example`
//! values are `Any{yaml}` holding the value as flow-style YAML (its JSON
//! text, which every YAML 1.2 parser — including `kube-openapi`'s
//! `parseGroupVersionKind` — reads back unchanged).

use rk_wire::protobuf::{begin_nested, end_nested, put_bytes, put_key, put_varint};
use serde_json::{Map, Value};

const WT_VARINT: u8 = 0;
const WT_I64: u8 = 1;
const WT_LEN: u8 = 2;

/// A document that cannot be represented as `openapi.v2.Document`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnosticError(String);

impl core::fmt::Display for GnosticError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "openapi protobuf: {}", self.0)
    }
}

impl std::error::Error for GnosticError {}

#[cold]
#[inline(never)]
pub(super) fn bad(what: &str) -> GnosticError {
    GnosticError(what.to_owned())
}

pub(super) type Res = Result<(), GnosticError>;

/// A protobuf writer (proto3: zero-valued scalars are omitted unless
/// written with an `_always` variant, as `oneof` members are).
pub(super) struct W {
    pub(super) out: Vec<u8>,
}

impl W {
    pub(super) fn string(&mut self, tag: u32, s: &str) {
        if !s.is_empty() {
            put_bytes(&mut self.out, tag, s.as_bytes());
        }
    }

    pub(super) fn string_always(&mut self, tag: u32, s: &str) {
        put_bytes(&mut self.out, tag, s.as_bytes());
    }

    pub(super) fn bool(&mut self, tag: u32, b: bool) {
        if b {
            put_key(&mut self.out, tag, WT_VARINT);
            put_varint(&mut self.out, 1);
        }
    }

    pub(super) fn bool_always(&mut self, tag: u32, b: bool) {
        put_key(&mut self.out, tag, WT_VARINT);
        put_varint(&mut self.out, u64::from(b));
    }

    pub(super) fn i64(&mut self, tag: u32, n: i64) {
        if n != 0 {
            put_key(&mut self.out, tag, WT_VARINT);
            put_varint(&mut self.out, u64::from_ne_bytes(n.to_ne_bytes()));
        }
    }

    pub(super) fn f64(&mut self, tag: u32, n: f64) {
        if n.to_bits() != 0 {
            put_key(&mut self.out, tag, WT_I64);
            self.out.extend_from_slice(&n.to_le_bytes());
        }
    }

    pub(super) fn f64_always(&mut self, tag: u32, n: f64) {
        put_key(&mut self.out, tag, WT_I64);
        self.out.extend_from_slice(&n.to_le_bytes());
    }

    pub(super) fn msg(&mut self, tag: u32, f: impl FnOnce(&mut Self) -> Res) -> Res {
        put_key(&mut self.out, tag, WT_LEN);
        let at = begin_nested(&mut self.out);
        f(self)?;
        end_nested(&mut self.out, at);
        Ok(())
    }
}

pub(super) fn obj<'a>(v: &'a Value, what: &str) -> Result<&'a Map<String, Value>, GnosticError> {
    v.as_object().ok_or_else(|| bad(what))
}

pub(super) fn s<'a>(m: &'a Map<String, Value>, k: &str) -> &'a str {
    m.get(k).and_then(Value::as_str).unwrap_or("")
}

pub(super) fn b(m: &Map<String, Value>, k: &str) -> bool {
    m.get(k).and_then(Value::as_bool).unwrap_or(false)
}

pub(super) fn int(m: &Map<String, Value>, k: &str) -> i64 {
    m.get(k).and_then(Value::as_i64).unwrap_or(0)
}

pub(super) fn num(m: &Map<String, Value>, k: &str) -> f64 {
    m.get(k).and_then(Value::as_f64).unwrap_or(0.0)
}

pub(super) fn strings(w: &mut W, tag: u32, m: &Map<String, Value>, k: &str) {
    match m.get(k) {
        Some(Value::Array(a)) => {
            for x in a.iter().filter_map(Value::as_str) {
                w.string_always(tag, x);
            }
        }
        Some(Value::String(x)) => w.string_always(tag, x),
        _ => {}
    }
}

/// `Any{yaml}` (the same message in `openapi.v2` and `openapi.v3`).
pub(super) fn any(w: &mut W, tag: u32, v: &Value) -> Res {
    w.msg(tag, |w| {
        let mut y = serde_json::to_string(v).map_err(|e| bad(&e.to_string()))?;
        y.push('\n');
        w.string(2, &y);
        Ok(())
    })
}

/// `repeated NamedAny vendor_extension = tag` for every `x-` key.
pub(super) fn vendor(w: &mut W, tag: u32, m: &Map<String, Value>) -> Res {
    for (k, v) in m.iter().filter(|(k, _)| k.starts_with("x-")) {
        w.msg(tag, |w| {
            w.string(1, k);
            any(w, 2, v)
        })?;
    }
    Ok(())
}

fn info(w: &mut W, v: &Value) -> Res {
    let m = obj(v, "info must be an object")?;
    w.string(1, s(m, "title"));
    w.string(2, s(m, "version"));
    w.string(3, s(m, "description"));
    w.string(4, s(m, "termsOfService"));
    if let Some(c) = m.get("contact").and_then(Value::as_object) {
        w.msg(5, |w| {
            w.string(1, s(c, "name"));
            w.string(2, s(c, "url"));
            w.string(3, s(c, "email"));
            vendor(w, 4, c)
        })?;
    }
    if let Some(l) = m.get("license").and_then(Value::as_object) {
        w.msg(6, |w| {
            w.string(1, s(l, "name"));
            w.string(2, s(l, "url"));
            vendor(w, 3, l)
        })?;
    }
    vendor(w, 7, m)
}

pub(super) fn external_docs(w: &mut W, tag: u32, m: &Map<String, Value>) -> Res {
    if let Some(e) = m.get("externalDocs").and_then(Value::as_object) {
        w.msg(tag, |w| {
            w.string(1, s(e, "description"));
            w.string(2, s(e, "url"));
            vendor(w, 3, e)
        })?;
    }
    Ok(())
}

fn schema(w: &mut W, v: &Value, depth: u32) -> Res {
    if depth > 64 {
        return Err(bad("schema nesting too deep"));
    }
    let m = obj(v, "schema must be an object")?;
    w.string(1, s(m, "$ref"));
    w.string(2, s(m, "format"));
    w.string(3, s(m, "title"));
    w.string(4, s(m, "description"));
    if let Some(d) = m.get("default") {
        any(w, 5, d)?;
    }
    w.f64(6, num(m, "multipleOf"));
    w.f64(7, num(m, "maximum"));
    w.bool(8, b(m, "exclusiveMaximum"));
    w.f64(9, num(m, "minimum"));
    w.bool(10, b(m, "exclusiveMinimum"));
    w.i64(11, int(m, "maxLength"));
    w.i64(12, int(m, "minLength"));
    w.string(13, s(m, "pattern"));
    w.i64(14, int(m, "maxItems"));
    w.i64(15, int(m, "minItems"));
    w.bool(16, b(m, "uniqueItems"));
    w.i64(17, int(m, "maxProperties"));
    w.i64(18, int(m, "minProperties"));
    strings(w, 19, m, "required");
    if let Some(Value::Array(e)) = m.get("enum") {
        for x in e {
            any(w, 20, x)?;
        }
    }
    match m.get("additionalProperties") {
        Some(Value::Bool(x)) => w.msg(21, |w| {
            w.bool_always(2, *x);
            Ok(())
        })?,
        Some(x @ Value::Object(_)) => w.msg(21, |w| w.msg(1, |w| schema(w, x, depth + 1)))?,
        _ => {}
    }
    if m.contains_key("type") {
        w.msg(22, |w| {
            strings(w, 1, m, "type");
            Ok(())
        })?;
    }
    match m.get("items") {
        Some(x @ Value::Object(_)) => w.msg(23, |w| w.msg(1, |w| schema(w, x, depth + 1)))?,
        Some(Value::Array(xs)) => w.msg(23, |w| {
            for x in xs {
                w.msg(1, |w| schema(w, x, depth + 1))?;
            }
            Ok(())
        })?,
        _ => {}
    }
    if let Some(Value::Array(xs)) = m.get("allOf") {
        for x in xs {
            w.msg(24, |w| schema(w, x, depth + 1))?;
        }
    }
    if let Some(Value::Object(props)) = m.get("properties") {
        w.msg(25, |w| named_schemas(w, 1, props, depth + 1))?;
    }
    w.string(26, s(m, "discriminator"));
    w.bool(27, b(m, "readOnly"));
    if let Some(x) = m.get("xml").and_then(Value::as_object) {
        w.msg(28, |w| {
            w.string(1, s(x, "name"));
            w.string(2, s(x, "namespace"));
            w.string(3, s(x, "prefix"));
            w.bool(4, b(x, "attribute"));
            w.bool(5, b(x, "wrapped"));
            vendor(w, 6, x)
        })?;
    }
    external_docs(w, 29, m)?;
    if let Some(e) = m.get("example") {
        any(w, 30, e)?;
    }
    vendor(w, 31, m)
}

/// `repeated NamedSchema` (`{name = 1, value = 2}`) under `tag`.
fn named_schemas(w: &mut W, tag: u32, m: &Map<String, Value>, depth: u32) -> Res {
    for (k, v) in m {
        w.msg(tag, |w| {
            w.string(1, k);
            w.msg(2, |w| schema(w, v, depth))
        })?;
    }
    Ok(())
}

/// `PrimitivesItems` (the `items` of a non-body parameter or header): every
/// validation field at its `OpenAPIv2.proto` number (`type` 1 … `multipleOf`
/// 17, vendor extensions 18).
fn primitives_items(w: &mut W, v: &Value, depth: u32) -> Res {
    if depth > 16 {
        return Err(bad("items nesting too deep"));
    }
    let m = obj(v, "items must be an object")?;
    w.string(1, s(m, "type"));
    w.string(2, s(m, "format"));
    if let Some(i) = m.get("items") {
        w.msg(3, |w| primitives_items(w, i, depth + 1))?;
    }
    w.string(4, s(m, "collectionFormat"));
    if let Some(d) = m.get("default") {
        any(w, 5, d)?;
    }
    w.f64(6, num(m, "maximum"));
    w.bool(7, b(m, "exclusiveMaximum"));
    w.f64(8, num(m, "minimum"));
    w.bool(9, b(m, "exclusiveMinimum"));
    w.i64(10, int(m, "maxLength"));
    w.i64(11, int(m, "minLength"));
    w.string(12, s(m, "pattern"));
    w.i64(13, int(m, "maxItems"));
    w.i64(14, int(m, "minItems"));
    w.bool(15, b(m, "uniqueItems"));
    if let Some(Value::Array(e)) = m.get("enum") {
        for x in e {
            any(w, 16, x)?;
        }
    }
    w.f64(17, num(m, "multipleOf"));
    vendor(w, 18, m)
}

/// Query / formData sub-schemas (`allowEmptyValue` at 5, vendor at 23).
fn non_body_with_empty(w: &mut W, m: &Map<String, Value>) -> Res {
    w.bool(1, b(m, "required"));
    w.string(2, s(m, "in"));
    w.string(3, s(m, "description"));
    w.string(4, s(m, "name"));
    w.bool(5, b(m, "allowEmptyValue"));
    w.string(6, s(m, "type"));
    w.string(7, s(m, "format"));
    if let Some(i) = m.get("items") {
        w.msg(8, |w| primitives_items(w, i, 0))?;
    }
    w.string(9, s(m, "collectionFormat"));
    if let Some(d) = m.get("default") {
        any(w, 10, d)?;
    }
    w.f64(11, num(m, "maximum"));
    w.bool(12, b(m, "exclusiveMaximum"));
    w.f64(13, num(m, "minimum"));
    w.bool(14, b(m, "exclusiveMinimum"));
    w.i64(15, int(m, "maxLength"));
    w.i64(16, int(m, "minLength"));
    w.string(17, s(m, "pattern"));
    w.i64(18, int(m, "maxItems"));
    w.i64(19, int(m, "minItems"));
    w.bool(20, b(m, "uniqueItems"));
    if let Some(Value::Array(e)) = m.get("enum") {
        for x in e {
            any(w, 21, x)?;
        }
    }
    w.f64(22, num(m, "multipleOf"));
    vendor(w, 23, m)
}

/// Path / header sub-schemas (no `allowEmptyValue`, vendor at 22).
fn non_body_plain(w: &mut W, m: &Map<String, Value>) -> Res {
    w.bool(1, b(m, "required"));
    w.string(2, s(m, "in"));
    w.string(3, s(m, "description"));
    w.string(4, s(m, "name"));
    w.string(5, s(m, "type"));
    w.string(6, s(m, "format"));
    if let Some(i) = m.get("items") {
        w.msg(7, |w| primitives_items(w, i, 0))?;
    }
    w.string(8, s(m, "collectionFormat"));
    if let Some(d) = m.get("default") {
        any(w, 9, d)?;
    }
    w.f64(10, num(m, "maximum"));
    w.bool(11, b(m, "exclusiveMaximum"));
    w.f64(12, num(m, "minimum"));
    w.bool(13, b(m, "exclusiveMinimum"));
    w.i64(14, int(m, "maxLength"));
    w.i64(15, int(m, "minLength"));
    w.string(16, s(m, "pattern"));
    w.i64(17, int(m, "maxItems"));
    w.i64(18, int(m, "minItems"));
    w.bool(19, b(m, "uniqueItems"));
    if let Some(Value::Array(e)) = m.get("enum") {
        for x in e {
            any(w, 20, x)?;
        }
    }
    w.f64(21, num(m, "multipleOf"));
    vendor(w, 22, m)
}

/// `Parameter` (oneof body / non-body).
fn parameter(w: &mut W, v: &Value) -> Res {
    let m = obj(v, "parameter must be an object")?;
    match s(m, "in") {
        "body" => w.msg(1, |w| {
            w.string(1, s(m, "description"));
            w.string(2, s(m, "name"));
            w.string(3, s(m, "in"));
            w.bool(4, b(m, "required"));
            if let Some(sc) = m.get("schema") {
                w.msg(5, |w| schema(w, sc, 0))?;
            }
            vendor(w, 6, m)
        }),
        "header" => w.msg(2, |w| w.msg(1, |w| non_body_plain(w, m))),
        "formData" => w.msg(2, |w| w.msg(2, |w| non_body_with_empty(w, m))),
        "query" => w.msg(2, |w| w.msg(3, |w| non_body_with_empty(w, m))),
        "path" => w.msg(2, |w| w.msg(4, |w| non_body_plain(w, m))),
        other => Err(bad(&format!("unsupported parameter location {other:?}"))),
    }
}

/// `ParametersItem` (oneof parameter / `$ref`).
fn parameters_item(w: &mut W, tag: u32, v: &Value) -> Res {
    let m = obj(v, "parameter must be an object")?;
    w.msg(tag, |w| {
        if m.contains_key("$ref") {
            w.msg(2, |w| {
                w.string(1, s(m, "$ref"));
                w.string(2, s(m, "description"));
                Ok(())
            })
        } else {
            w.msg(1, |w| parameter(w, v))
        }
    })
}

/// `Header` (a response header object).
fn header(w: &mut W, m: &Map<String, Value>) -> Res {
    w.string(1, s(m, "type"));
    w.string(2, s(m, "format"));
    if let Some(i) = m.get("items") {
        w.msg(3, |w| primitives_items(w, i, 0))?;
    }
    w.string(4, s(m, "collectionFormat"));
    if let Some(d) = m.get("default") {
        any(w, 5, d)?;
    }
    w.f64(6, num(m, "maximum"));
    w.bool(7, b(m, "exclusiveMaximum"));
    w.f64(8, num(m, "minimum"));
    w.bool(9, b(m, "exclusiveMinimum"));
    w.i64(10, int(m, "maxLength"));
    w.i64(11, int(m, "minLength"));
    w.string(12, s(m, "pattern"));
    w.i64(13, int(m, "maxItems"));
    w.i64(14, int(m, "minItems"));
    w.bool(15, b(m, "uniqueItems"));
    if let Some(Value::Array(e)) = m.get("enum") {
        for x in e {
            any(w, 16, x)?;
        }
    }
    w.f64(17, num(m, "multipleOf"));
    w.string(18, s(m, "description"));
    vendor(w, 19, m)
}

/// `Response`: description, schema, `headers` (`Headers` of
/// `NamedHeader`), `examples` (`Examples` of `NamedAny`), vendor
/// extensions.
fn response(w: &mut W, m: &Map<String, Value>) -> Res {
    w.string(1, s(m, "description"));
    if let Some(sc) = m.get("schema") {
        w.msg(2, |w| w.msg(1, |w| schema(w, sc, 0)))?;
    }
    if let Some(hs) = m.get("headers") {
        let hs = obj(hs, "response headers must be an object")?;
        w.msg(3, |w| {
            for (name, h) in hs {
                let hm = obj(h, "response header must be an object")?;
                w.msg(1, |w| {
                    w.string(1, name);
                    w.msg(2, |w| header(w, hm))
                })?;
            }
            Ok(())
        })?;
    }
    if let Some(ex) = m.get("examples") {
        let ex = obj(ex, "response examples must be an object")?;
        w.msg(4, |w| {
            for (mime, v) in ex {
                w.msg(1, |w| {
                    w.string(1, mime);
                    any(w, 2, v)
                })?;
            }
            Ok(())
        })?;
    }
    vendor(w, 5, m)
}

fn operation(w: &mut W, v: &Value) -> Res {
    let m = obj(v, "operation must be an object")?;
    strings(w, 1, m, "tags");
    w.string(2, s(m, "summary"));
    w.string(3, s(m, "description"));
    external_docs(w, 4, m)?;
    w.string(5, s(m, "operationId"));
    strings(w, 6, m, "produces");
    strings(w, 7, m, "consumes");
    if let Some(Value::Array(ps)) = m.get("parameters") {
        for p in ps {
            parameters_item(w, 8, p)?;
        }
    }
    if let Some(Value::Object(rs)) = m.get("responses") {
        w.msg(9, |w| {
            for (code, r) in rs.iter().filter(|(k, _)| !k.starts_with("x-")) {
                let rm = obj(r, "response must be an object")?;
                w.msg(1, |w| {
                    w.string(1, code);
                    w.msg(2, |w| {
                        if rm.contains_key("$ref") {
                            w.msg(2, |w| {
                                w.string(1, s(rm, "$ref"));
                                w.string(2, s(rm, "description"));
                                Ok(())
                            })
                        } else {
                            w.msg(1, |w| response(w, rm))
                        }
                    })
                })?;
            }
            vendor(w, 2, rs)
        })?;
    }
    strings(w, 10, m, "schemes");
    w.bool(11, b(m, "deprecated"));
    security(w, 12, m.get("security"))?;
    vendor(w, 13, m)
}

fn path_item(w: &mut W, v: &Value) -> Res {
    let m = obj(v, "path item must be an object")?;
    w.string(1, s(m, "$ref"));
    for (tag, method) in [
        (2, "get"),
        (3, "put"),
        (4, "post"),
        (5, "delete"),
        (6, "options"),
        (7, "head"),
        (8, "patch"),
    ] {
        if let Some(op) = m.get(method) {
            w.msg(tag, |w| operation(w, op))?;
        }
    }
    if let Some(Value::Array(ps)) = m.get("parameters") {
        for p in ps {
            parameters_item(w, 9, p)?;
        }
    }
    vendor(w, 10, m)
}

/// `repeated SecurityRequirement` under `tag`.
pub(super) fn security(w: &mut W, tag: u32, v: Option<&Value>) -> Res {
    let Some(Value::Array(reqs)) = v else {
        return Ok(());
    };
    for r in reqs {
        let rm = obj(r, "security requirement must be an object")?;
        w.msg(tag, |w| {
            for (name, scopes) in rm {
                w.msg(1, |w| {
                    w.string(1, name);
                    w.msg(2, |w| {
                        if let Value::Array(a) = scopes {
                            for x in a.iter().filter_map(Value::as_str) {
                                w.string_always(1, x);
                            }
                        }
                        Ok(())
                    })
                })?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn security_definitions(w: &mut W, m: &Map<String, Value>) -> Res {
    for (name, d) in m {
        let dm = obj(d, "security definition must be an object")?;
        w.msg(1, |w| {
            w.string(1, name);
            w.msg(2, |w| match s(dm, "type") {
                "basic" => w.msg(1, |w| {
                    w.string(1, "basic");
                    w.string(2, s(dm, "description"));
                    vendor(w, 3, dm)
                }),
                "apiKey" => w.msg(2, |w| {
                    w.string(1, "apiKey");
                    w.string(2, s(dm, "name"));
                    w.string(3, s(dm, "in"));
                    w.string(4, s(dm, "description"));
                    vendor(w, 5, dm)
                }),
                other => Err(bad(&format!("unsupported security definition {other:?}"))),
            })
        })?;
    }
    Ok(())
}

/// Whether `v` encodes cleanly as a Swagger 2.0 `PathItem` under the
/// `gnostic` v2 protobuf compiler.
pub(crate) fn validate_path_item(v: &Value) -> bool {
    let mut w = W { out: Vec::new() };
    path_item(&mut w, v).is_ok()
}

/// Encodes a Swagger 2.0 document as `openapi.v2.Document`.
pub fn encode_document(doc: &Value) -> Result<Vec<u8>, GnosticError> {
    let m = obj(doc, "document must be an object")?;
    if s(m, "swagger") != "2.0" {
        return Err(bad("swagger must be \"2.0\""));
    }
    let mut w = W {
        out: Vec::with_capacity(1 << 20),
    };
    w.string(1, "2.0");
    if let Some(i) = m.get("info") {
        w.msg(2, |w| info(w, i))?;
    }
    w.string(3, s(m, "host"));
    w.string(4, s(m, "basePath"));
    strings(&mut w, 5, m, "schemes");
    strings(&mut w, 6, m, "consumes");
    strings(&mut w, 7, m, "produces");
    if let Some(Value::Object(paths)) = m.get("paths") {
        w.msg(8, |w| {
            vendor(w, 1, paths)?;
            for (p, item) in paths.iter().filter(|(k, _)| k.starts_with('/')) {
                w.msg(2, |w| {
                    w.string(1, p);
                    w.msg(2, |w| path_item(w, item))
                })?;
            }
            Ok(())
        })?;
    }
    if let Some(Value::Object(defs)) = m.get("definitions") {
        w.msg(9, |w| named_schemas(w, 1, defs, 0))?;
    }
    if let Some(Value::Object(params)) = m.get("parameters") {
        w.msg(10, |w| {
            for (name, p) in params {
                w.msg(1, |w| {
                    w.string(1, name);
                    w.msg(2, |w| parameter(w, p))
                })?;
            }
            Ok(())
        })?;
    }
    if let Some(Value::Object(rs)) = m.get("responses") {
        w.msg(11, |w| {
            for (name, r) in rs {
                let rm = obj(r, "response must be an object")?;
                w.msg(1, |w| {
                    w.string(1, name);
                    w.msg(2, |w| response(w, rm))
                })?;
            }
            Ok(())
        })?;
    }
    security(&mut w, 12, m.get("security"))?;
    if let Some(Value::Object(sd)) = m.get("securityDefinitions") {
        w.msg(13, |w| security_definitions(w, sd))?;
    }
    if let Some(Value::Array(tags)) = m.get("tags") {
        for t in tags {
            let tm = obj(t, "tag must be an object")?;
            w.msg(14, |w| {
                w.string(1, s(tm, "name"));
                w.string(2, s(tm, "description"));
                external_docs(w, 3, tm)?;
                vendor(w, 4, tm)
            })?;
        }
    }
    external_docs(&mut w, 15, m)?;
    vendor(&mut w, 16, m)?;
    Ok(w.out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn minimal_document_bytes() {
        let doc = json!({
            "swagger": "2.0",
            "info": { "title": "T", "version": "v" },
            "paths": {},
            "definitions": {
                "D": { "type": "object", "x-a": true, "additionalProperties": false }
            }
        });
        let pb = encode_document(&doc).unwrap();
        let expected: Vec<u8> = [
            &[0x0a, 3][..],
            b"2.0",
            &[0x12, 6, 0x0a, 1, b'T', 0x12, 1, b'v'],
            &[0x42, 0],
            // definitions { additional_properties { name: "D" value: Schema } }
            &[0x4a, 40, 0x0a, 38, 0x0a, 1, b'D', 0x12, 33],
            // additional_properties { boolean: false }
            &[0xaa, 0x01, 2, 0x10, 0x00],
            // type { value: "object" }
            &[0xb2, 0x01, 8, 0x0a, 6],
            b"object",
            // vendor_extension { name: "x-a" value { yaml: "true\n" } }
            &[0xfa, 0x01, 14, 0x0a, 3],
            b"x-a",
            &[0x12, 7, 0x12, 5],
            b"true\n",
        ]
        .concat();
        assert_eq!(pb, expected);
        assert!(encode_document(&json!({ "swagger": "3.0" })).is_err());
    }

    #[test]
    fn response_headers_and_examples() {
        let mut w = W { out: Vec::new() };
        let r = json!({
            "description": "OK",
            "headers": { "X-Rate": { "type": "integer", "description": "d" } },
            "examples": { "application/json": { "a": 1 } }
        });
        response(&mut w, r.as_object().unwrap()).unwrap();
        let expected: Vec<u8> = [
            &[0x0a, 2][..],
            b"OK",
            // headers { additional_properties { name: "X-Rate" value: Header } }
            &[0x1a, 25, 0x0a, 23, 0x0a, 6],
            b"X-Rate",
            &[0x12, 13, 0x0a, 7],
            b"integer",
            &[0x92, 0x01, 1, b'd'],
            // examples { additional_properties { name value { yaml } } }
            &[0x22, 32, 0x0a, 30, 0x0a, 16],
            b"application/json",
            &[0x12, 10, 0x12, 8],
            b"{\"a\":1}\n",
        ]
        .concat();
        assert_eq!(w.out, expected);
        assert!(
            response(
                &mut W { out: Vec::new() },
                json!({ "headers": [] }).as_object().unwrap()
            )
            .is_err()
        );
    }

    /// Response-header array `items` keep every `PrimitivesItems`
    /// constraint (`minimum: 1` …) at its proto field number, nested
    /// `items` included.
    #[test]
    fn header_primitives_items_keep_every_constraint() {
        let mut w = W { out: Vec::new() };
        let h = json!({
            "type": "array",
            "items": {
                "type": "integer",
                "items": { "type": "string", "minItems": 2 },
                "collectionFormat": "csv",
                "maximum": 9,
                "exclusiveMaximum": true,
                "minimum": 1,
                "exclusiveMinimum": true,
                "maxLength": 3,
                "minLength": 1,
                "pattern": "p",
                "maxItems": 4,
                "uniqueItems": true,
                "multipleOf": 2
            }
        });
        header(&mut w, h.as_object().unwrap()).unwrap();
        let items: Vec<u8> = [
            &[0x0a, 7][..],
            b"integer",
            // items { type: "string" min_items: 2 }
            &[0x1a, 10, 0x0a, 6],
            b"string",
            &[0x70, 2],
            &[0x22, 3],
            b"csv",
            &[0x31],
            &9f64.to_le_bytes(),
            &[0x38, 1, 0x41],
            &1f64.to_le_bytes(),
            &[
                0x48, 1, 0x50, 3, 0x58, 1, 0x62, 1, b'p', 0x68, 4, 0x78, 1, 0x89, 0x01,
            ],
            &2f64.to_le_bytes(),
        ]
        .concat();
        let expected: Vec<u8> = [
            &[0x0a, 5][..],
            b"array",
            &[0x1a, u8::try_from(items.len()).unwrap()],
            &items,
        ]
        .concat();
        assert_eq!(w.out, expected);
    }
}
