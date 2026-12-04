//! OpenAPI 3.0 JSON → `gnostic` `openapi.v3.Document` protobuf
//! (`github.com/google/gnostic-models/openapiv3/OpenAPIv3.proto`), the body
//! of `/openapi/v3/<group-version>` for
//! `application/com.github.proto-openapi.spec.v3@v1.0+protobuf`
//! (client-go `openapi.ContentTypeOpenAPIV3PB`), mirroring
//! `kube-openapi`'s `handler3` (`ToV3ProtoBinary`: the gnostic compiler
//! over the JSON document, then `proto.Marshal`).
//!
//! * Field numbers follow the generated proto; every message is written in
//!   field-number order, map-like objects (`paths`, `properties`,
//!   `components.*`, `content`, `responses`) as repeated `Named*` pairs in
//!   document key order, and proto3 scalars are omitted at their zero value
//!   while `oneof` members (`DefaultType`, `AdditionalPropertiesItem`) are
//!   always written, exactly like Go's `proto.Marshal`.
//! * `*OrReference` messages pick `reference` for any object carrying
//!   `$ref` (`Reference{_ref, summary, description}`), the concrete message
//!   otherwise.
//! * `Schema.default` is `DefaultType` (number / boolean / string; an
//!   object or array default compiles to an empty `DefaultType`, like
//!   gnostic). Specification extensions (`x-kubernetes-*`), `example`,
//!   `enum` values and `Example.value` are `Any{yaml}` holding the value's
//!   JSON text (flow-style YAML), as in the v2 encoder.

use serde_json::{Map, Value};

use super::gnostic::{
    GnosticError, Res, W, any, b, bad, external_docs, int, num, obj, s, security, strings, vendor,
};

const MAX_DEPTH: u32 = 64;

fn info(w: &mut W, v: &Value) -> Res {
    let m = obj(v, "info must be an object")?;
    w.string(1, s(m, "title"));
    w.string(2, s(m, "description"));
    w.string(3, s(m, "termsOfService"));
    if let Some(c) = m.get("contact").and_then(Value::as_object) {
        w.msg(4, |w| {
            w.string(1, s(c, "name"));
            w.string(2, s(c, "url"));
            w.string(3, s(c, "email"));
            vendor(w, 4, c)
        })?;
    }
    if let Some(l) = m.get("license").and_then(Value::as_object) {
        w.msg(5, |w| {
            w.string(1, s(l, "name"));
            w.string(2, s(l, "url"));
            vendor(w, 3, l)
        })?;
    }
    w.string(6, s(m, "version"));
    vendor(w, 7, m)?;
    w.string(8, s(m, "summary"));
    Ok(())
}

/// `Strings` (`repeated NamedString`).
fn named_strings(w: &mut W, tag: u32, m: &Map<String, Value>) -> Res {
    w.msg(tag, |w| {
        for (k, v) in m {
            w.msg(1, |w| {
                w.string(1, k);
                w.string(2, v.as_str().unwrap_or(""));
                Ok(())
            })?;
        }
        Ok(())
    })
}

/// `repeated Server` under `tag` from `m["servers"]`.
fn servers(w: &mut W, tag: u32, m: &Map<String, Value>) -> Res {
    let Some(Value::Array(xs)) = m.get("servers") else {
        return Ok(());
    };
    for x in xs {
        let sm = obj(x, "server must be an object")?;
        w.msg(tag, |w| server(w, sm))?;
    }
    Ok(())
}

fn server(w: &mut W, m: &Map<String, Value>) -> Res {
    w.string(1, s(m, "url"));
    w.string(2, s(m, "description"));
    if let Some(vars) = m.get("variables") {
        let vars = obj(vars, "server variables must be an object")?;
        w.msg(3, |w| {
            for (name, v) in vars {
                let vm = obj(v, "server variable must be an object")?;
                w.msg(1, |w| {
                    w.string(1, name);
                    w.msg(2, |w| {
                        strings(w, 1, vm, "enum");
                        w.string(2, s(vm, "default"));
                        w.string(3, s(vm, "description"));
                        vendor(w, 4, vm)
                    })
                })?;
            }
            Ok(())
        })?;
    }
    vendor(w, 4, m)
}

/// `Reference{_ref, summary, description}`.
fn reference(w: &mut W, m: &Map<String, Value>) {
    w.string(1, s(m, "$ref"));
    w.string(2, s(m, "summary"));
    w.string(3, s(m, "description"));
}

/// A `*OrReference` under `tag`: `reference` (2) for a `$ref` object,
/// otherwise the concrete message (1) written by `f`.
fn or_ref(
    w: &mut W,
    tag: u32,
    v: &Value,
    what: &str,
    f: impl FnOnce(&mut W, &Map<String, Value>) -> Res,
) -> Res {
    let m = obj(v, what)?;
    w.msg(tag, |w| {
        if m.contains_key("$ref") {
            w.msg(2, |w| {
                reference(w, m);
                Ok(())
            })
        } else {
            w.msg(1, |w| f(w, m))
        }
    })
}

/// A map-like object as `repeated Named*{name = 1, value = 2}` wrapped in
/// a message under `tag` (`additional_properties = 1`).
fn named_map(
    w: &mut W,
    tag: u32,
    v: &Value,
    what: &str,
    mut f: impl FnMut(&mut W, &Value) -> Res,
) -> Res {
    let m = obj(v, what)?;
    w.msg(tag, |w| {
        for (k, x) in m {
            w.msg(1, |w| {
                w.string(1, k);
                f(w, x)
            })?;
        }
        Ok(())
    })
}

fn schema_or_ref(w: &mut W, tag: u32, v: &Value, depth: u32) -> Res {
    or_ref(w, tag, v, "schema must be an object", |w, m| {
        schema(w, m, depth)
    })
}

/// `DefaultType` (`oneof number / boolean / string`; empty otherwise).
fn default_type(w: &mut W, tag: u32, v: &Value) -> Res {
    w.msg(tag, |w| {
        match v {
            Value::Number(n) => w.f64_always(1, n.as_f64().unwrap_or(0.0)),
            Value::Bool(x) => w.bool_always(2, *x),
            Value::String(x) => w.string_always(3, x),
            _ => {}
        }
        Ok(())
    })
}

fn xml(w: &mut W, tag: u32, m: &Map<String, Value>) -> Res {
    if let Some(x) = m.get("xml").and_then(Value::as_object) {
        w.msg(tag, |w| {
            w.string(1, s(x, "name"));
            w.string(2, s(x, "namespace"));
            w.string(3, s(x, "prefix"));
            w.bool(4, b(x, "attribute"));
            w.bool(5, b(x, "wrapped"));
            vendor(w, 6, x)
        })?;
    }
    Ok(())
}

fn schema(w: &mut W, m: &Map<String, Value>, depth: u32) -> Res {
    if depth > MAX_DEPTH {
        return Err(bad("schema nesting too deep"));
    }
    w.bool(1, b(m, "nullable"));
    if let Some(d) = m.get("discriminator") {
        let dm = obj(d, "discriminator must be an object")?;
        w.msg(2, |w| {
            w.string(1, s(dm, "propertyName"));
            if let Some(Value::Object(map)) = dm.get("mapping") {
                named_strings(w, 2, map)?;
            }
            vendor(w, 3, dm)
        })?;
    }
    w.bool(3, b(m, "readOnly"));
    w.bool(4, b(m, "writeOnly"));
    xml(w, 5, m)?;
    external_docs(w, 6, m)?;
    if let Some(e) = m.get("example") {
        any(w, 7, e)?;
    }
    w.bool(8, b(m, "deprecated"));
    w.string(9, s(m, "title"));
    w.f64(10, num(m, "multipleOf"));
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
    w.i64(21, int(m, "maxProperties"));
    w.i64(22, int(m, "minProperties"));
    strings(w, 23, m, "required");
    if let Some(Value::Array(e)) = m.get("enum") {
        for x in e {
            any(w, 24, x)?;
        }
    }
    w.string(25, s(m, "type"));
    for (tag, key) in [(26, "allOf"), (27, "oneOf"), (28, "anyOf")] {
        if let Some(Value::Array(xs)) = m.get(key) {
            for x in xs {
                schema_or_ref(w, tag, x, depth + 1)?;
            }
        }
    }
    if let Some(n) = m.get("not") {
        let nm = obj(n, "not must be an object")?;
        w.msg(29, |w| schema(w, nm, depth + 1))?;
    }
    match m.get("items") {
        Some(Value::Array(xs)) => w.msg(30, |w| {
            for x in xs {
                schema_or_ref(w, 1, x, depth + 1)?;
            }
            Ok(())
        })?,
        Some(x) => w.msg(30, |w| schema_or_ref(w, 1, x, depth + 1))?,
        None => {}
    }
    if let Some(p) = m.get("properties") {
        named_map(w, 31, p, "properties must be an object", |w, x| {
            schema_or_ref(w, 2, x, depth + 1)
        })?;
    }
    match m.get("additionalProperties") {
        Some(Value::Bool(x)) => w.msg(32, |w| {
            w.bool_always(2, *x);
            Ok(())
        })?,
        Some(x @ Value::Object(_)) => w.msg(32, |w| schema_or_ref(w, 1, x, depth + 1))?,
        Some(_) => return Err(bad("additionalProperties must be a boolean or an object")),
        None => {}
    }
    if let Some(d) = m.get("default") {
        default_type(w, 33, d)?;
    }
    w.string(34, s(m, "description"));
    w.string(35, s(m, "format"));
    vendor(w, 36, m)
}

fn example(w: &mut W, m: &Map<String, Value>) -> Res {
    w.string(1, s(m, "summary"));
    w.string(2, s(m, "description"));
    if let Some(v) = m.get("value") {
        any(w, 3, v)?;
    }
    w.string(4, s(m, "externalValue"));
    vendor(w, 5, m)
}

/// `ExamplesOrReferences` under `tag` from `m["examples"]`.
fn examples(w: &mut W, tag: u32, m: &Map<String, Value>) -> Res {
    match m.get("examples") {
        Some(ex) => named_map(w, tag, ex, "examples must be an object", |w, x| {
            or_ref(w, 2, x, "example must be an object", example)
        }),
        None => Ok(()),
    }
}

fn encoding(w: &mut W, m: &Map<String, Value>) -> Res {
    w.string(1, s(m, "contentType"));
    headers(w, 2, m)?;
    w.string(3, s(m, "style"));
    w.bool(4, b(m, "explode"));
    w.bool(5, b(m, "allowReserved"));
    vendor(w, 6, m)
}

fn media_type(w: &mut W, m: &Map<String, Value>) -> Res {
    if let Some(sc) = m.get("schema") {
        schema_or_ref(w, 1, sc, 0)?;
    }
    if let Some(e) = m.get("example") {
        any(w, 2, e)?;
    }
    examples(w, 3, m)?;
    if let Some(enc) = m.get("encoding") {
        named_map(w, 4, enc, "encoding must be an object", |w, x| {
            let em = obj(x, "encoding must be an object")?;
            w.msg(2, |w| encoding(w, em))
        })?;
    }
    vendor(w, 5, m)
}

/// `MediaTypes` under `tag` from `m["content"]`.
fn content(w: &mut W, tag: u32, m: &Map<String, Value>) -> Res {
    match m.get("content") {
        Some(c) => named_map(w, tag, c, "content must be an object", |w, x| {
            let mm = obj(x, "media type must be an object")?;
            w.msg(2, |w| media_type(w, mm))
        }),
        None => Ok(()),
    }
}

fn header(w: &mut W, m: &Map<String, Value>) -> Res {
    w.string(1, s(m, "description"));
    w.bool(2, b(m, "required"));
    w.bool(3, b(m, "deprecated"));
    w.bool(4, b(m, "allowEmptyValue"));
    w.string(5, s(m, "style"));
    w.bool(6, b(m, "explode"));
    w.bool(7, b(m, "allowReserved"));
    if let Some(sc) = m.get("schema") {
        schema_or_ref(w, 8, sc, 0)?;
    }
    if let Some(e) = m.get("example") {
        any(w, 9, e)?;
    }
    examples(w, 10, m)?;
    content(w, 11, m)?;
    vendor(w, 12, m)
}

/// `HeadersOrReferences` under `tag` from `m["headers"]`.
fn headers(w: &mut W, tag: u32, m: &Map<String, Value>) -> Res {
    match m.get("headers") {
        Some(hs) => named_map(w, tag, hs, "headers must be an object", |w, x| {
            or_ref(w, 2, x, "header must be an object", header)
        }),
        None => Ok(()),
    }
}

fn parameter(w: &mut W, m: &Map<String, Value>) -> Res {
    w.string(1, s(m, "name"));
    w.string(2, s(m, "in"));
    w.string(3, s(m, "description"));
    w.bool(4, b(m, "required"));
    w.bool(5, b(m, "deprecated"));
    w.bool(6, b(m, "allowEmptyValue"));
    w.string(7, s(m, "style"));
    w.bool(8, b(m, "explode"));
    w.bool(9, b(m, "allowReserved"));
    if let Some(sc) = m.get("schema") {
        schema_or_ref(w, 10, sc, 0)?;
    }
    if let Some(e) = m.get("example") {
        any(w, 11, e)?;
    }
    examples(w, 12, m)?;
    content(w, 13, m)?;
    vendor(w, 14, m)
}

/// `repeated ParameterOrReference` under `tag` from `m["parameters"]`.
fn parameters(w: &mut W, tag: u32, m: &Map<String, Value>) -> Res {
    match m.get("parameters") {
        Some(Value::Array(ps)) => {
            for p in ps {
                or_ref(w, tag, p, "parameter must be an object", parameter)?;
            }
            Ok(())
        }
        Some(_) => Err(bad("parameters must be an array")),
        None => Ok(()),
    }
}

fn request_body(w: &mut W, m: &Map<String, Value>) -> Res {
    w.string(1, s(m, "description"));
    content(w, 2, m)?;
    w.bool(3, b(m, "required"));
    vendor(w, 4, m)
}

/// `AnyOrExpression`: an object compiles to `Expression` (its members as
/// `NamedAny`), anything else to `Any`.
fn any_or_expression(w: &mut W, tag: u32, v: &Value) -> Res {
    w.msg(tag, |w| match v {
        Value::Object(m) => w.msg(2, |w| {
            for (k, x) in m {
                w.msg(1, |w| {
                    w.string(1, k);
                    any(w, 2, x)
                })?;
            }
            Ok(())
        }),
        other => any(w, 1, other),
    })
}

fn link(w: &mut W, m: &Map<String, Value>) -> Res {
    w.string(1, s(m, "operationRef"));
    w.string(2, s(m, "operationId"));
    if let Some(p) = m.get("parameters") {
        any_or_expression(w, 3, p)?;
    }
    if let Some(r) = m.get("requestBody") {
        any_or_expression(w, 4, r)?;
    }
    w.string(5, s(m, "description"));
    if let Some(sv) = m.get("server") {
        let sm = obj(sv, "server must be an object")?;
        w.msg(6, |w| server(w, sm))?;
    }
    vendor(w, 7, m)
}

fn response(w: &mut W, m: &Map<String, Value>) -> Res {
    w.string(1, s(m, "description"));
    headers(w, 2, m)?;
    content(w, 3, m)?;
    if let Some(l) = m.get("links") {
        named_map(w, 4, l, "links must be an object", |w, x| {
            or_ref(w, 2, x, "link must be an object", link)
        })?;
    }
    vendor(w, 5, m)
}

fn response_or_ref(w: &mut W, tag: u32, v: &Value) -> Res {
    or_ref(w, tag, v, "response must be an object", response)
}

/// `Responses`: `default` (1), status codes (2), extensions (3).
fn responses(w: &mut W, v: &Value) -> Res {
    let m = obj(v, "responses must be an object")?;
    if let Some(d) = m.get("default") {
        response_or_ref(w, 1, d)?;
    }
    for (code, r) in m
        .iter()
        .filter(|(k, _)| *k != "default" && !k.starts_with("x-"))
    {
        w.msg(2, |w| {
            w.string(1, code);
            response_or_ref(w, 2, r)
        })?;
    }
    vendor(w, 3, m)
}

fn callback(w: &mut W, m: &Map<String, Value>, depth: u32) -> Res {
    for (p, item) in m.iter().filter(|(k, _)| !k.starts_with("x-")) {
        w.msg(1, |w| {
            w.string(1, p);
            w.msg(2, |w| path_item(w, item, depth + 1))
        })?;
    }
    vendor(w, 2, m)
}

/// `CallbacksOrReferences` under `tag` from `m["callbacks"]`.
fn callbacks(w: &mut W, tag: u32, m: &Map<String, Value>, depth: u32) -> Res {
    match m.get("callbacks") {
        Some(cb) => named_map(w, tag, cb, "callbacks must be an object", |w, x| {
            or_ref(w, 2, x, "callback must be an object", |w, cm| {
                callback(w, cm, depth)
            })
        }),
        None => Ok(()),
    }
}

fn operation(w: &mut W, v: &Value, depth: u32) -> Res {
    let m = obj(v, "operation must be an object")?;
    strings(w, 1, m, "tags");
    w.string(2, s(m, "summary"));
    w.string(3, s(m, "description"));
    external_docs(w, 4, m)?;
    w.string(5, s(m, "operationId"));
    parameters(w, 6, m)?;
    if let Some(rb) = m.get("requestBody") {
        or_ref(w, 7, rb, "requestBody must be an object", request_body)?;
    }
    if let Some(r) = m.get("responses") {
        w.msg(8, |w| responses(w, r))?;
    }
    callbacks(w, 9, m, depth)?;
    w.bool(10, b(m, "deprecated"));
    security(w, 11, m.get("security"))?;
    servers(w, 12, m)?;
    vendor(w, 13, m)
}

fn path_item(w: &mut W, v: &Value, depth: u32) -> Res {
    if depth > MAX_DEPTH {
        return Err(bad("callback nesting too deep"));
    }
    let m = obj(v, "path item must be an object")?;
    w.string(1, s(m, "$ref"));
    w.string(2, s(m, "summary"));
    w.string(3, s(m, "description"));
    for (tag, method) in [
        (4, "get"),
        (5, "put"),
        (6, "post"),
        (7, "delete"),
        (8, "options"),
        (9, "head"),
        (10, "patch"),
        (11, "trace"),
    ] {
        if let Some(op) = m.get(method) {
            w.msg(tag, |w| operation(w, op, depth))?;
        }
    }
    servers(w, 12, m)?;
    parameters(w, 13, m)?;
    vendor(w, 14, m)
}

fn oauth_flow(w: &mut W, m: &Map<String, Value>) -> Res {
    w.string(1, s(m, "authorizationUrl"));
    w.string(2, s(m, "tokenUrl"));
    w.string(3, s(m, "refreshUrl"));
    if let Some(Value::Object(sc)) = m.get("scopes") {
        named_strings(w, 4, sc)?;
    }
    vendor(w, 5, m)
}

fn security_scheme(w: &mut W, m: &Map<String, Value>) -> Res {
    w.string(1, s(m, "type"));
    w.string(2, s(m, "description"));
    w.string(3, s(m, "name"));
    w.string(4, s(m, "in"));
    w.string(5, s(m, "scheme"));
    w.string(6, s(m, "bearerFormat"));
    if let Some(f) = m.get("flows") {
        let fm = obj(f, "flows must be an object")?;
        w.msg(7, |w| {
            for (tag, key) in [
                (1, "implicit"),
                (2, "password"),
                (3, "clientCredentials"),
                (4, "authorizationCode"),
            ] {
                if let Some(x) = fm.get(key) {
                    let xm = obj(x, "oauth flow must be an object")?;
                    w.msg(tag, |w| oauth_flow(w, xm))?;
                }
            }
            vendor(w, 5, fm)
        })?;
    }
    w.string(8, s(m, "openIdConnectUrl"));
    vendor(w, 9, m)
}

fn components(w: &mut W, v: &Value) -> Res {
    let m = obj(v, "components must be an object")?;
    if let Some(x) = m.get("schemas") {
        named_map(w, 1, x, "components.schemas must be an object", |w, s| {
            schema_or_ref(w, 2, s, 0)
        })?;
    }
    if let Some(x) = m.get("responses") {
        named_map(w, 2, x, "components.responses must be an object", |w, r| {
            response_or_ref(w, 2, r)
        })?;
    }
    if let Some(x) = m.get("parameters") {
        named_map(
            w,
            3,
            x,
            "components.parameters must be an object",
            |w, p| or_ref(w, 2, p, "parameter must be an object", parameter),
        )?;
    }
    examples(w, 4, m)?;
    if let Some(x) = m.get("requestBodies") {
        named_map(
            w,
            5,
            x,
            "components.requestBodies must be an object",
            |w, r| or_ref(w, 2, r, "requestBody must be an object", request_body),
        )?;
    }
    headers(w, 6, m)?;
    if let Some(x) = m.get("securitySchemes") {
        named_map(
            w,
            7,
            x,
            "components.securitySchemes must be an object",
            |w, sc| {
                or_ref(
                    w,
                    2,
                    sc,
                    "security scheme must be an object",
                    security_scheme,
                )
            },
        )?;
    }
    if let Some(x) = m.get("links") {
        named_map(w, 8, x, "components.links must be an object", |w, l| {
            or_ref(w, 2, l, "link must be an object", link)
        })?;
    }
    callbacks(w, 9, m, 0)?;
    vendor(w, 10, m)
}

/// Whether `v` encodes cleanly as an inline (non-`$ref`) OpenAPI 3.0
/// `RequestBody` under the `gnostic` v3 protobuf compiler.
pub(crate) fn validate_request_body(v: &Value) -> bool {
    let Ok(m) = obj(v, "requestBody must be an object") else {
        return false;
    };
    if m.contains_key("$ref") {
        return false;
    }
    let mut w = W { out: Vec::new() };
    request_body(&mut w, m).is_ok()
}

/// Whether `v` encodes cleanly as an OpenAPI 3.0 `PathItem` under the
/// `gnostic` v3 protobuf compiler.
pub(crate) fn validate_path_item(v: &Value) -> bool {
    let mut w = W { out: Vec::new() };
    path_item(&mut w, v, 0).is_ok()
}

/// Encodes an OpenAPI 3.0 document as `openapi.v3.Document`.
pub fn encode_document(doc: &Value) -> Result<Vec<u8>, GnosticError> {
    let m = obj(doc, "document must be an object")?;
    let version = s(m, "openapi");
    // `openapi.v3.Document` is the OpenAPI 3.0 wire schema (and Kubernetes
    // serves 3.0 only): a 3.1 `type: ["string", "null"]` would silently
    // become an unconstrained field.
    if !version.starts_with("3.0.") {
        return Err(bad("openapi must be 3.0.x"));
    }
    let mut w = W {
        out: Vec::with_capacity(256 * 1024),
    };
    w.string(1, version);
    if let Some(i) = m.get("info") {
        w.msg(2, |w| info(w, i))?;
    }
    servers(&mut w, 3, m)?;
    if let Some(p) = m.get("paths") {
        let pm = obj(p, "paths must be an object")?;
        w.msg(4, |w| {
            for (path, item) in pm.iter().filter(|(k, _)| !k.starts_with("x-")) {
                w.msg(1, |w| {
                    w.string(1, path);
                    w.msg(2, |w| path_item(w, item, 0))
                })?;
            }
            vendor(w, 2, pm)
        })?;
    }
    if let Some(c) = m.get("components") {
        w.msg(5, |w| components(w, c))?;
    }
    security(&mut w, 6, m.get("security"))?;
    if let Some(Value::Array(tags)) = m.get("tags") {
        for t in tags {
            let tm = obj(t, "tag must be an object")?;
            w.msg(7, |w| {
                w.string(1, s(tm, "name"));
                w.string(2, s(tm, "description"));
                external_docs(w, 3, tm)?;
                vendor(w, 4, tm)
            })?;
        }
    }
    external_docs(&mut w, 8, m)?;
    vendor(&mut w, 9, m)?;
    Ok(w.out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn minimal_document_bytes() {
        let doc = json!({
            "openapi": "3.0.0",
            "info": { "title": "T", "version": "v" },
            "paths": {},
            "components": { "schemas": {
                "D": {
                    "type": "object",
                    "default": {},
                    "properties": { "p": { "$ref": "#/x", "description": "r" } },
                    "x-a": true
                }
            } }
        });
        let pb = encode_document(&doc).unwrap();
        let expected: Vec<u8> = [
            &[0x0a, 5][..],
            b"3.0.0",
            // info { title: "T" version: "v" }
            &[0x12, 6, 0x0a, 1, b'T', 0x32, 1, b'v'],
            // paths {}
            &[0x22, 0],
            // components { schemas { additional_properties { name: "D" value: SchemaOrReference } } }
            &[0x2a, 60, 0x0a, 58, 0x0a, 56, 0x0a, 1, b'D', 0x12, 51],
            // schema (1) {
            &[0x0a, 49],
            // type: "object" (25)
            &[0xca, 0x01, 6],
            b"object",
            // properties (31) { additional_properties { name: "p" value { reference { _ref: "#/x" description: "r" } } } }
            &[
                0xfa, 0x01, 17, 0x0a, 15, 0x0a, 1, b'p', 0x12, 10, 0x12, 8, 0x0a, 3,
            ],
            b"#/x",
            &[0x1a, 1, b'r'],
            // default (33) {}
            &[0x8a, 0x02, 0],
            // specification_extension (36) { name: "x-a" value { yaml: "true\n" } }
            &[0xa2, 0x02, 14, 0x0a, 3],
            b"x-a",
            &[0x12, 7, 0x12, 5],
            b"true\n",
        ]
        .concat();
        assert_eq!(pb, expected);
        assert!(encode_document(&json!({ "openapi": "2.0" })).is_err());
        assert!(encode_document(&json!({ "openapi": "3.1.0", "info": {}, "paths": {} })).is_err());
        assert!(
            encode_document(
                &json!({ "openapi": "3.0.0", "paths": { "/a": { "parameters": {} } } })
            )
            .is_err()
        );
    }

    #[test]
    fn default_type_oneof_always_written() {
        let mut w = W { out: Vec::new() };
        default_type(&mut w, 33, &json!("")).unwrap();
        default_type(&mut w, 33, &json!(false)).unwrap();
        default_type(&mut w, 33, &json!(0)).unwrap();
        let mut expected = vec![0x8a, 0x02, 2, 0x1a, 0, 0x8a, 0x02, 2, 0x10, 0];
        expected.extend_from_slice(&[0x8a, 0x02, 9, 0x09]);
        expected.extend_from_slice(&0.0f64.to_le_bytes());
        assert_eq!(w.out, expected);
    }
}
