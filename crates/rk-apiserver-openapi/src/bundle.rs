//! External pre-built OpenAPI bundles (`openapi.gz`) and dynamic pruning to
//! the served catalog.
//!
//! A bundle is a gzip-compressed JSON document, either
//!
//! * a bare Swagger 2.0 document (`kubectl get --raw /openapi/v2 | gzip`), or
//! * `{"openapi_v2": {…swagger 2.0…}, "openapi_v3": {"api/v1": {…}, "apis/apps/v1": {…}}}`
//!   (either half optional; v3 keys are the `/openapi/v3/<key>` paths).
//!
//! Loading is fail-closed: the compressed input and the decompressed JSON
//! are both capped (gzip bombs stop at the cap), every gzip member's CRC /
//! length trailer must verify, concatenated members (RFC 1952 §2.2) are
//! decoded up to the exact end of the input (trailing garbage or a
//! truncated member is corrupt), and every document is validated
//! (`swagger: "2.0"` / `openapi: 3.0.x`, object-typed `info` / `paths` /
//! `definitions` / `components.schemas`, protobuf-encodable v2 and v3).
//!
//! Pruning keeps only what the current [`OpenApiCatalog`] serves: paths of
//! served group-versions **and** resources / subresources, then a full
//! transitive fixed point over every `$ref` (`#/definitions/`,
//! `#/parameters/`, `#/responses/` in v2; every `#/components/<section>/`
//! in v3) from those paths and from definitions carrying a served
//! `x-kubernetes-group-version-kind` (whose list is itself trimmed to served
//! entries), so no kept component ever dangles.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::io::Read as _;
use std::path::Path;

use bytes::Bytes;
use serde_json::{Map, Value};

use crate::catalog::OpenApiCatalog;

/// Default cap on the decompressed bundle (64 MiB).
pub const DEFAULT_MAX_DECOMPRESSED: usize = 64 * 1024 * 1024;
/// Cap on the compressed bundle file (32 MiB).
pub const MAX_COMPRESSED: usize = 32 * 1024 * 1024;

/// Why a bundle was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleError(String);

impl BundleError {
    /// Human-readable reason.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for BundleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "invalid OpenAPI bundle: {}", self.0)
    }
}

impl std::error::Error for BundleError {}

const _: () = assert!(core::mem::size_of::<BundleError>() <= 24);

#[cold]
#[inline(never)]
fn bad(msg: impl Into<String>) -> BundleError {
    BundleError(msg.into())
}

/// A validated external OpenAPI bundle stored as compact gzip-compressed
/// JSON [`Bytes`] per document (avoiding ~250–400 MiB of permanently resident
/// `serde_json::Value` DOM trees).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenApiBundle {
    v2_gz: Option<Bytes>,
    v3_gz: BTreeMap<String, Bytes>,
}

fn compress_doc(d: &Value) -> Result<Bytes, BundleError> {
    let json = serde_json::to_vec(d).map_err(|e| bad(format!("encode document: {e}")))?;
    Ok(Bytes::from(crate::catalog::gzip_default(&json)))
}

fn decompress_doc(gz: &[u8]) -> Option<Value> {
    let mut json = Vec::new();
    flate2::read::GzDecoder::new(gz)
        .read_to_end(&mut json)
        .ok()?;
    serde_json::from_slice(&json).ok()
}

impl OpenApiBundle {
    /// Loads a gzip bundle with the default decompression cap.
    pub fn from_gzip(data: &[u8]) -> Result<Self, BundleError> {
        Self::from_gzip_with_limit(data, DEFAULT_MAX_DECOMPRESSED)
    }

    /// Loads a gzip bundle, rejecting more than `max_decompressed` bytes of
    /// JSON.
    pub fn from_gzip_with_limit(data: &[u8], max_decompressed: usize) -> Result<Self, BundleError> {
        if data.len() > MAX_COMPRESSED {
            return Err(bad(format!(
                "compressed size {} exceeds {MAX_COMPRESSED} bytes",
                data.len()
            )));
        }
        if !data.starts_with(&[0x1f, 0x8b]) {
            return Err(bad("not a gzip stream (bad magic)"));
        }
        let cap = u64::try_from(max_decompressed).unwrap_or(u64::MAX);
        let mut json = Vec::with_capacity(data.len().saturating_mul(4).min(max_decompressed));
        // Every member is decoded and verified; input left over after the
        // last complete member must itself be a valid member, so trailing
        // garbage and truncation both fail.
        flate2::read::MultiGzDecoder::new(data)
            .take(cap.saturating_add(1))
            .read_to_end(&mut json)
            .map_err(|e| bad(format!("corrupt gzip stream: {e}")))?;
        if json.len() > max_decompressed {
            return Err(bad(format!(
                "decompressed size exceeds {max_decompressed} bytes"
            )));
        }
        Self::from_json(&json)
    }

    /// Loads a gzip bundle file (compressed size capped at
    /// [`MAX_COMPRESSED`]).
    pub fn from_path(path: &Path) -> Result<Self, BundleError> {
        let f =
            std::fs::File::open(path).map_err(|e| bad(format!("open {}: {e}", path.display())))?;
        let mut data = Vec::new();
        f.take(u64::try_from(MAX_COMPRESSED).unwrap_or(u64::MAX) + 1)
            .read_to_end(&mut data)
            .map_err(|e| bad(format!("read {}: {e}", path.display())))?;
        Self::from_gzip(&data)
    }

    /// Loads an uncompressed bundle.
    pub fn from_json(json: &[u8]) -> Result<Self, BundleError> {
        let v: Value =
            serde_json::from_slice(json).map_err(|e| bad(format!("invalid JSON: {e}")))?;
        let Value::Object(mut root) = v else {
            return Err(bad("top level must be a JSON object"));
        };
        let (v2, v3) = if root.contains_key("swagger") {
            (Some(Value::Object(root)), Map::new())
        } else if root.contains_key("openapi_v2") || root.contains_key("openapi_v3") {
            let v2 = root.remove("openapi_v2");
            let v3 = match root.remove("openapi_v3") {
                None => Map::new(),
                Some(Value::Object(m)) => m,
                Some(_) => return Err(bad("openapi_v3 must be an object")),
            };
            (v2, v3)
        } else {
            return Err(bad(
                "expected a swagger 2.0 document or {openapi_v2, openapi_v3}",
            ));
        };
        let v2_gz = match v2 {
            Some(d) => {
                validate_v2(&d)?;
                Some(compress_doc(&d)?)
            }
            None => None,
        };
        let mut out = BTreeMap::new();
        for (k, d) in v3 {
            validate_v3(&k, &d)?;
            let gz = compress_doc(&d)?;
            drop(d);
            out.insert(k, gz);
        }
        Ok(Self { v2_gz, v3_gz: out })
    }

    /// The Swagger 2.0 document, if bundled (decompressed transiently).
    #[must_use]
    pub fn v2(&self) -> Option<Value> {
        self.v2_gz.as_deref().and_then(decompress_doc)
    }

    /// The OpenAPI v3 document `key` (`apis/apps/v1`), if bundled
    /// (decompressed transiently).
    #[must_use]
    pub fn v3(&self, key: &str) -> Option<Value> {
        self.v3_gz
            .get(key)
            .map(Bytes::as_ref)
            .and_then(decompress_doc)
    }

    /// Bundled v3 keys.
    pub fn v3_keys(&self) -> impl Iterator<Item = &str> {
        self.v3_gz.keys().map(String::as_str)
    }
}

fn object_field<'a>(
    m: &'a Map<String, Value>,
    k: &str,
    what: &str,
) -> Result<&'a Map<String, Value>, BundleError> {
    m.get(k)
        .and_then(Value::as_object)
        .ok_or_else(|| bad(format!("{what}: `{k}` must be an object")))
}

fn validate_v2(d: &Value) -> Result<(), BundleError> {
    let m = d
        .as_object()
        .ok_or_else(|| bad("v2: document must be an object"))?;
    if m.get("swagger").and_then(Value::as_str) != Some("2.0") {
        return Err(bad("v2: `swagger` must be \"2.0\""));
    }
    object_field(m, "info", "v2")?;
    let paths = object_field(m, "paths", "v2")?;
    object_field(m, "definitions", "v2")?;
    if let Some(p) = paths
        .keys()
        .find(|p| !p.starts_with('/') && !p.starts_with("x-"))
    {
        return Err(bad(format!("v2: path {p:?} must start with '/'")));
    }
    super::gnostic::encode_document(d).map_err(|e| bad(format!("v2: {e}")))?;
    Ok(())
}

fn validate_v3(key: &str, d: &Value) -> Result<(), BundleError> {
    let what = format!("v3 {key:?}");
    if key.is_empty() || key.starts_with('/') || key.contains("..") || key.contains('?') {
        return Err(bad(format!("{what}: invalid document key")));
    }
    let m = d
        .as_object()
        .ok_or_else(|| bad(format!("{what}: document must be an object")))?;
    if !m
        .get("openapi")
        .and_then(Value::as_str)
        .is_some_and(|v| v.starts_with("3.0."))
    {
        // Kubernetes serves OpenAPI 3.0 only, and `openapi.v3.Document` is
        // the 3.0 wire schema (3.1 type arrays would encode as nothing).
        return Err(bad(format!("{what}: `openapi` must be 3.0.x")));
    }
    object_field(m, "info", &what)?;
    object_field(m, "paths", &what)?;
    if let Some(c) = m.get("components") {
        let c = c
            .as_object()
            .ok_or_else(|| bad(format!("{what}: `components` must be an object")))?;
        if c.contains_key("schemas") {
            object_field(c, "schemas", &what)?;
        }
    }
    super::gnostic_v3::encode_document(d).map_err(|e| bad(format!("{what}: {e}")))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Pruning
// ---------------------------------------------------------------------------

/// Meta kinds every served group-version registers (`DeleteOptions`, …).
const META_KINDS: [&str; 12] = [
    "APIGroup",
    "APIGroupList",
    "APIResourceList",
    "APIVersions",
    "CreateOptions",
    "DeleteOptions",
    "GetOptions",
    "ListOptions",
    "PatchOptions",
    "Status",
    "UpdateOptions",
    "WatchEvent",
];

/// The served `(group, version, kind)` set of `snap`.
fn served_gvks(snap: &dyn OpenApiCatalog) -> BTreeSet<(String, String, String)> {
    let mut out = BTreeSet::new();
    for g in snap.groups() {
        for v in &g.versions {
            let gv = |k: &str| (g.name.clone(), v.version.clone(), k.to_owned());
            for k in META_KINDS {
                out.insert(gv(k));
            }
            for r in &v.resources {
                out.insert(gv(&r.kind));
                out.insert(gv(&r.list_kind));
                for s in &r.subresources {
                    if s.group.is_empty() && s.version.is_empty() {
                        out.insert(gv(&s.kind));
                    } else {
                        out.insert((s.group.clone(), s.version.clone(), s.kind.clone()));
                    }
                }
            }
        }
    }
    out
}

fn split(path: &str) -> Vec<&str> {
    path.split('/').filter(|s| !s.is_empty()).collect()
}

/// Whether the resource path `rest` (segments after the group-version
/// prefix) addresses a served resource / subresource of `group/version`.
fn resource_served(snap: &dyn OpenApiCatalog, group: &str, version: &str, rest: &[&str]) -> bool {
    let rest = match rest.first() {
        Some(&"watch") => rest.get(1..).unwrap_or_default(),
        _ => rest,
    };
    let check = |resource: &str, sub: Option<&str>, namespaced: Option<bool>| {
        snap.resource(group, version, resource).is_some_and(|r| {
            namespaced.is_none_or(|n| n == r.namespaced)
                && sub.is_none_or(|s| r.subresources.iter().any(|x| x.name == s))
        })
    };
    // Namespaced form: namespaces/{namespace}/<resource>[/{name}[/<sub>]],
    // plus the connect form …/{name}/proxy/{path}.
    if let (Some(&"namespaces"), Some(_), Some(res)) = (rest.first(), rest.get(1), rest.get(2)) {
        let proxy_path = rest.len() == 6 && rest.get(4) == Some(&"proxy");
        if (rest.len() <= 5 || proxy_path) && check(res, rest.get(4).copied(), Some(true)) {
            return true;
        }
    }
    // Cluster form (or the all-namespaces list of a namespaced kind):
    // <resource>[/{name}[/<sub>[/{path}]]].
    match rest {
        [res] => check(res, None, None),
        [res, _name] => check(res, None, Some(false)),
        [res, _name, sub] => check(res, Some(sub), Some(false)),
        [res, _name, sub, _path] if *sub == "proxy" => check(res, Some(sub), Some(false)),
        _ => false,
    }
}

/// Whether `path` (a v2 / v3 path key) is served.
#[doc(hidden)]
#[allow(missing_docs)]
pub fn path_served(snap: &dyn OpenApiCatalog, path: &str) -> bool {
    let segs = split(path);
    match segs.as_slice() {
        ["api"] => snap.group("").is_some(),
        ["api", v, rest @ ..] => {
            snap.version("", v).is_some() && (rest.is_empty() || resource_served(snap, "", v, rest))
        }
        ["apis"] => snap.groups().iter().any(|g| !g.name.is_empty()),
        ["apis", g] => snap.group(g).is_some_and(|g| !g.name.is_empty()),
        ["apis", g, v, rest @ ..] => {
            snap.version(g, v).is_some() && (rest.is_empty() || resource_served(snap, g, v, rest))
        }
        ["version"] => true,
        [".well-known", "openid-configuration"] | ["openid", "v1", "jwks"] => snap.oidc_discovery(),
        _ => false,
    }
}

/// Which OpenAPI version's schema map (`definitions` vs `components.schemas`)
/// a document uses.
#[derive(Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
#[allow(missing_docs)]
pub enum SchemaLoc {
    /// Swagger 2.0 `definitions` (`#/definitions/`).
    V2,
    /// OpenAPI 3.0 `components.schemas` (`#/components/schemas/`).
    V3,
}

impl SchemaLoc {
    const fn prefix(self) -> &'static str {
        match self {
            Self::V2 => V2_SECTIONS[0].0,
            Self::V3 => V3_SECTIONS[0].0,
        }
    }

    #[doc(hidden)]
    #[allow(missing_docs)]
    pub const fn sections(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::V2 => &V2_SECTIONS,
            Self::V3 => &V3_SECTIONS,
        }
    }

    fn container(self, dst: &Map<String, Value>) -> Option<&Map<String, Value>> {
        match self {
            Self::V2 => Some(dst),
            Self::V3 => dst.get("components").and_then(Value::as_object),
        }
    }

    fn container_mut(self, dst: &mut Map<String, Value>) -> Option<&mut Map<String, Value>> {
        match self {
            Self::V2 => Some(dst),
            Self::V3 => dst.get_mut("components").and_then(Value::as_object_mut),
        }
    }

    fn schemas(self, dst: &Map<String, Value>) -> Option<&Map<String, Value>> {
        match self {
            Self::V2 => dst.get("definitions").and_then(Value::as_object),
            Self::V3 => self
                .container(dst)
                .and_then(|c| c.get("schemas"))
                .and_then(Value::as_object),
        }
    }

    fn schemas_mut(self, dst: &mut Map<String, Value>) -> Option<&mut Map<String, Value>> {
        match self {
            Self::V2 => dst.get_mut("definitions").and_then(Value::as_object_mut),
            Self::V3 => self
                .container_mut(dst)
                .and_then(|c| c.get_mut("schemas"))
                .and_then(Value::as_object_mut),
        }
    }
}

/// Structural OpenAPI v2 / v3 context while walking `$ref`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
#[allow(missing_docs)]
pub enum RefNode {
    /// Top-level Swagger 2.0 or OpenAPI 3.0 document.
    Doc,
    /// OpenAPI 3.0 `components` object.
    Components,
    /// `paths` / `webhooks` map (`path -> PathItem`; `x-*` extensions skipped).
    Paths,
    /// Path Item Object (or `$ref`).
    PathItem,
    /// Operation Object (`get`, `post`, ...).
    Operation,
    /// Operation `responses` map (`status | "default" -> Response`; `x-*` skipped).
    Responses,
    /// Response Object (or `$ref`).
    Response,
    /// Parameter Object (or `$ref`).
    Parameter,
    /// Header Object (or `$ref`).
    Header,
    /// Request Body Object (or `$ref`, v3).
    RequestBody,
    /// Media Type Object (v3).
    MediaType,
    /// Encoding Object (v3).
    Encoding,
    /// Example Object (or `$ref`, v3).
    Example,
    /// Security Scheme Object (or `$ref`, v3).
    SecurityScheme,
    /// Link Object (or `$ref`, v3).
    Link,
    /// Callback Object (or `$ref`, v3).
    Callback,
    /// Schema Object (or `$ref`).
    Schema,
    /// Named map (`properties`, `definitions`, `components.schemas`, ...) where
    /// every key is an arbitrary user/component name (including `"$ref"`,
    /// `"example"`, `"default"`, etc.) and every value is a `Schema`.
    SchemaMap,
    /// Named map of `Response` objects.
    ResponseMap,
    /// Named map of `Parameter` objects.
    ParameterMap,
    /// Named map of `Header` objects.
    HeaderMap,
    /// Named map of `RequestBody` objects.
    RequestBodyMap,
    /// Named map of `MediaType` objects (`content`).
    MediaTypeMap,
    /// Named map of `Encoding` objects (`encoding`).
    EncodingMap,
    /// Named map of `Example` objects (`examples` in v3).
    ExampleMap,
    /// Named map of `SecurityScheme` objects (`securitySchemes` in v3).
    SecuritySchemeMap,
    /// Named map of `Link` objects (`links`).
    LinkMap,
    /// Named map of `Callback` objects (`callbacks`).
    CallbackMap,
}

/// How the structure-aware `$ref` walker handles one object member `(key, val)`.
#[derive(Clone, Copy)]
enum KeyAction {
    /// If `val` is a JSON string, visit it as a `$ref`; if non-string (e.g. an
    /// object or array), recurse into it with the given child node.
    RefOrChild(RefNode),
    /// Recurse into `val` with the given child node.
    Child(RefNode),
    /// Literal payload (`example`, `examples` in v2 Response, `value` in v3
    /// Example, `default`, `enum`, `const`) or non-ref field: skip completely.
    Skip,
}

fn component_map_node(key: &str) -> Option<RefNode> {
    match key {
        "schemas" => Some(RefNode::SchemaMap),
        "responses" => Some(RefNode::ResponseMap),
        "parameters" => Some(RefNode::ParameterMap),
        "examples" => Some(RefNode::ExampleMap),
        "requestBodies" => Some(RefNode::RequestBodyMap),
        "headers" => Some(RefNode::HeaderMap),
        "securitySchemes" => Some(RefNode::SecuritySchemeMap),
        "links" => Some(RefNode::LinkMap),
        "callbacks" => Some(RefNode::CallbackMap),
        _ => None,
    }
}

fn section_entry_node(loc: SchemaLoc, section_key: &str) -> RefNode {
    match (loc, section_key) {
        (_, "responses") => RefNode::Response,
        (_, "parameters") => RefNode::Parameter,
        (SchemaLoc::V3, "examples") => RefNode::Example,
        (SchemaLoc::V3, "requestBodies") => RefNode::RequestBody,
        (SchemaLoc::V3, "headers") => RefNode::Header,
        (SchemaLoc::V3, "securitySchemes") => RefNode::SecurityScheme,
        (SchemaLoc::V3, "links") => RefNode::Link,
        (SchemaLoc::V3, "callbacks") => RefNode::Callback,
        // v2 `definitions` and v3 `schemas` (default).
        _ => RefNode::Schema,
    }
}

fn schema_child_action(key: &str) -> KeyAction {
    match key {
        "$ref" => KeyAction::RefOrChild(RefNode::Schema),
        "properties" | "patternProperties" | "definitions" | "$defs" | "dependentSchemas"
        | "dependencies" => KeyAction::Child(RefNode::SchemaMap),
        "additionalProperties"
        | "additionalItems"
        | "items"
        | "prefixItems"
        | "contains"
        | "allOf"
        | "anyOf"
        | "oneOf"
        | "not"
        | "if"
        | "then"
        | "else"
        | "propertyNames" => KeyAction::Child(RefNode::Schema),
        // `example`, `examples`, `default`, `enum`, `const` are literal payload values.
        _ => KeyAction::Skip,
    }
}

fn child_action(loc: SchemaLoc, node: RefNode, key: &str) -> KeyAction {
    match node {
        RefNode::Doc => match (loc, key) {
            (_, "paths") | (SchemaLoc::V3, "webhooks") => KeyAction::Child(RefNode::Paths),
            (SchemaLoc::V2, "definitions") => KeyAction::Child(RefNode::SchemaMap),
            (SchemaLoc::V2, "parameters") => KeyAction::Child(RefNode::ParameterMap),
            (SchemaLoc::V2, "responses") => KeyAction::Child(RefNode::ResponseMap),
            (SchemaLoc::V3, "components") => KeyAction::Child(RefNode::Components),
            _ => KeyAction::Skip,
        },
        RefNode::Components => component_map_node(key).map_or(KeyAction::Skip, KeyAction::Child),
        RefNode::Paths => {
            if key.starts_with("x-") {
                KeyAction::Skip
            } else {
                KeyAction::Child(RefNode::PathItem)
            }
        }
        RefNode::PathItem => match key {
            "$ref" => KeyAction::RefOrChild(RefNode::PathItem),
            "get" | "put" | "post" | "delete" | "options" | "head" | "patch" | "trace" => {
                KeyAction::Child(RefNode::Operation)
            }
            "parameters" => KeyAction::Child(RefNode::Parameter),
            _ => KeyAction::Skip,
        },
        RefNode::Operation => match (loc, key) {
            (_, "parameters") => KeyAction::Child(RefNode::Parameter),
            (SchemaLoc::V3, "requestBody") => KeyAction::Child(RefNode::RequestBody),
            (_, "responses") => KeyAction::Child(RefNode::Responses),
            (SchemaLoc::V3, "callbacks") => KeyAction::Child(RefNode::CallbackMap),
            _ => KeyAction::Skip,
        },
        RefNode::Responses => {
            if key.starts_with("x-") {
                KeyAction::Skip
            } else {
                KeyAction::Child(RefNode::Response)
            }
        }
        RefNode::Response => match (loc, key) {
            (_, "$ref") => KeyAction::RefOrChild(RefNode::Response),
            (SchemaLoc::V2, "schema") => KeyAction::Child(RefNode::Schema),
            (_, "headers") => KeyAction::Child(RefNode::HeaderMap),
            (SchemaLoc::V3, "content") => KeyAction::Child(RefNode::MediaTypeMap),
            (SchemaLoc::V3, "links") => KeyAction::Child(RefNode::LinkMap),
            // v2 Response `examples` is arbitrary MIME-keyed literal payload data.
            _ => KeyAction::Skip,
        },
        RefNode::Parameter => match (loc, key) {
            (_, "$ref") => KeyAction::RefOrChild(RefNode::Parameter),
            (_, "schema") => KeyAction::Child(RefNode::Schema),
            (SchemaLoc::V3, "content") => KeyAction::Child(RefNode::MediaTypeMap),
            (SchemaLoc::V3, "examples") => KeyAction::Child(RefNode::ExampleMap),
            // `example`, `default`, `enum`, `const` are literal payload values.
            _ => KeyAction::Skip,
        },
        RefNode::Header => match (loc, key) {
            (_, "$ref") => KeyAction::RefOrChild(RefNode::Header),
            (SchemaLoc::V3, "schema") => KeyAction::Child(RefNode::Schema),
            (SchemaLoc::V3, "content") => KeyAction::Child(RefNode::MediaTypeMap),
            (SchemaLoc::V3, "examples") => KeyAction::Child(RefNode::ExampleMap),
            _ => KeyAction::Skip,
        },
        RefNode::RequestBody => match key {
            "$ref" => KeyAction::RefOrChild(RefNode::RequestBody),
            "content" => KeyAction::Child(RefNode::MediaTypeMap),
            _ => KeyAction::Skip,
        },
        RefNode::MediaType => match key {
            "schema" => KeyAction::Child(RefNode::Schema),
            "examples" => KeyAction::Child(RefNode::ExampleMap),
            "encoding" => KeyAction::Child(RefNode::EncodingMap),
            _ => KeyAction::Skip,
        },
        RefNode::Encoding => match key {
            "headers" => KeyAction::Child(RefNode::HeaderMap),
            _ => KeyAction::Skip,
        },
        RefNode::Example => match key {
            "$ref" => KeyAction::RefOrChild(RefNode::Example),
            // `value` is arbitrary literal example data.
            _ => KeyAction::Skip,
        },
        RefNode::SecurityScheme => match key {
            "$ref" => KeyAction::RefOrChild(RefNode::SecurityScheme),
            _ => KeyAction::Skip,
        },
        RefNode::Link => match key {
            "$ref" => KeyAction::RefOrChild(RefNode::Link),
            // `parameters` and `requestBody` on a Link are runtime expressions / literals.
            _ => KeyAction::Skip,
        },
        RefNode::Callback => {
            if key == "$ref" {
                KeyAction::RefOrChild(RefNode::PathItem)
            } else if key.starts_with("x-") {
                KeyAction::Skip
            } else {
                KeyAction::Child(RefNode::PathItem)
            }
        }
        RefNode::Schema => schema_child_action(key),
        RefNode::SchemaMap => KeyAction::Child(RefNode::Schema),
        RefNode::ResponseMap => KeyAction::Child(RefNode::Response),
        RefNode::ParameterMap => KeyAction::Child(RefNode::Parameter),
        RefNode::HeaderMap => KeyAction::Child(RefNode::Header),
        RefNode::RequestBodyMap => KeyAction::Child(RefNode::RequestBody),
        RefNode::MediaTypeMap => KeyAction::Child(RefNode::MediaType),
        RefNode::EncodingMap => KeyAction::Child(RefNode::Encoding),
        RefNode::ExampleMap => KeyAction::Child(RefNode::Example),
        RefNode::SecuritySchemeMap => KeyAction::Child(RefNode::SecurityScheme),
        RefNode::LinkMap => KeyAction::Child(RefNode::Link),
        RefNode::CallbackMap => KeyAction::Child(RefNode::Callback),
    }
}

/// Visits every real OpenAPI `$ref` string under `v` along with its
/// referencing site's [`RefNode`] kind, skipping literal payload values
/// (`example`, `examples` in v2 Response, `value` in v3 Example, `default`,
/// `enum`, `const`) while always recursing into named maps (e.g.
/// `properties["$ref"]`, `properties["example"]`) and non-string `$ref`
/// values.
fn visit_refs<'a, F: FnMut(&'a str, RefNode)>(
    v: &'a Value,
    loc: SchemaLoc,
    node: RefNode,
    f: &mut F,
) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                match child_action(loc, node, k) {
                    KeyAction::RefOrChild(child) => match x.as_str() {
                        Some(r) => f(r, node),
                        None => visit_refs(x, loc, child, f),
                    },
                    KeyAction::Child(child) => visit_refs(x, loc, child, f),
                    KeyAction::Skip => {}
                }
            }
        }
        Value::Array(a) => {
            for x in a {
                visit_refs(x, loc, node, f);
            }
        }
        _ => {}
    }
}

/// Mutable twin of [`visit_refs`]: visits every real OpenAPI `$ref` string
/// under `v` in place along with its referencing site's [`RefNode`] kind.
fn visit_refs_mut<F: FnMut(&mut String, RefNode)>(
    v: &mut Value,
    loc: SchemaLoc,
    node: RefNode,
    f: &mut F,
) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                match child_action(loc, node, k) {
                    KeyAction::RefOrChild(child) => match x {
                        Value::String(r) => f(r, node),
                        other => visit_refs_mut(other, loc, child, f),
                    },
                    KeyAction::Child(child) => visit_refs_mut(x, loc, child, f),
                    KeyAction::Skip => {}
                }
            }
        }
        Value::Array(a) => {
            for x in a.iter_mut() {
                visit_refs_mut(x, loc, node, f);
            }
        }
        _ => {}
    }
}

/// Collects every real OpenAPI `$ref` string under `v` in structural context `node`.
#[cfg(feature = "test-support")]
#[doc(hidden)]
#[allow(missing_docs)]
pub fn collect_refs<'a>(v: &'a Value, loc: SchemaLoc, node: RefNode, out: &mut Vec<&'a str>) {
    visit_refs(v, loc, node, &mut |r, _| out.push(r));
}

/// Keeps only served GVK entries; `None` if none remain.
fn trim_gvks(v: &Value, served: &BTreeSet<(String, String, String)>) -> Option<Value> {
    let kept: Vec<Value> = v
        .as_array()?
        .iter()
        .filter(|e| served.contains(&gvk_of(e)))
        .cloned()
        .collect();
    (!kept.is_empty()).then_some(Value::Array(kept))
}

#[doc(hidden)]
#[allow(missing_docs)]
pub const GVK_EXT: &str = "x-kubernetes-group-version-kind";

/// The `$ref`-able sections of a Swagger 2.0 document: `(pointer prefix,
/// key)`. The first is the definitions section.
#[doc(hidden)]
#[allow(missing_docs)]
pub const V2_SECTIONS: [(&str, &str); 3] = [
    ("#/definitions/", "definitions"),
    ("#/parameters/", "parameters"),
    ("#/responses/", "responses"),
];

/// The `$ref`-able sections of `components` in an OpenAPI 3.0 document.
/// The first is the schemas section.
#[doc(hidden)]
#[allow(missing_docs)]
pub const V3_SECTIONS: [(&str, &str); 9] = [
    ("#/components/schemas/", "schemas"),
    ("#/components/responses/", "responses"),
    ("#/components/parameters/", "parameters"),
    ("#/components/examples/", "examples"),
    ("#/components/requestBodies/", "requestBodies"),
    ("#/components/headers/", "headers"),
    ("#/components/securitySchemes/", "securitySchemes"),
    ("#/components/links/", "links"),
    ("#/components/callbacks/", "callbacks"),
];

/// Strict RFC 6901 §3 unescaping of one reference token (`~1` -> `/`,
/// `~0` -> `~`); returns `None` on any invalid `~` escape (such as `~2` or
/// a trailing `~`).
#[doc(hidden)]
#[allow(missing_docs)]
pub fn unescape_pointer(s: &str) -> Option<String> {
    if !s.contains('~') {
        return Some(s.to_owned());
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '~' {
            match chars.next()? {
                '0' => out.push('~'),
                '1' => out.push('/'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// RFC 6901 escaping of one reference token (`~` then `/`).
fn escape_pointer(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

/// RFC 3986 §2.1 percent-decoding of a URI fragment; `None` on a malformed
/// escape or a non-UTF-8 result.
fn percent_decode(s: &str) -> Option<String> {
    if !s.contains('%') {
        return Some(s.to_owned());
    }
    let hex = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let (hi, lo) = (hex(*b.get(i + 1)?)?, hex(*b.get(i + 2)?)?);
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// RFC 3986 §3.5 percent-encoding of a URI fragment: every byte outside
/// `pchar / "/" / "?"` (including `%` itself) becomes `%XX`.
fn percent_encode_fragment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&b) {
            out.push(char::from(b));
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            for nibble in [b >> 4, b & 0xF] {
                out.push(char::from(
                    HEX.get(usize::from(nibble)).copied().unwrap_or(b'0'),
                ));
            }
        }
    }
    out
}

/// `(section index, component name, pointer suffix)` a local `$ref`
/// points into: the URI fragment is percent-decoded into a JSON pointer
/// (RFC 6901 §6), whose component token is then `~`-unescaped
/// (`#/components/schemas/%57idget` and `#/definitions/a~1b` name `Widget`
/// and `a/b`). The suffix is the rest of the (decoded, still
/// `~`-escaped) pointer after the component token (`/properties/spec`, or
/// `""` for the component itself).
#[doc(hidden)]
#[allow(missing_docs)]
pub fn resolve_pointer(sections: &[(&str, &str)], r: &str) -> Option<(usize, String, String)> {
    let pointer = decode_local_pointer(r)?;
    sections.iter().enumerate().find_map(|(i, (prefix, _))| {
        let rest = pointer.strip_prefix(prefix.strip_prefix('#').unwrap_or(prefix))?;
        let (name, suffix) = rest
            .split_once('/')
            .map_or((rest, String::new()), |(n, s)| (n, format!("/{s}")));
        if name.is_empty() {
            return None;
        }
        Some((i, unescape_pointer(name)?, suffix))
    })
}

/// `(section index, component name)` a local `$ref` points into (see
/// [`resolve_pointer`]).
#[cfg(feature = "test-support")]
#[doc(hidden)]
#[allow(missing_docs)]
pub fn resolve_ref(sections: &[(&str, &str)], r: &str) -> Option<(usize, String)> {
    resolve_pointer(sections, r).map(|(i, name, _)| (i, name))
}

/// A `$ref` target inside a document's `$ref`-able component sections:
/// `(section index, component name, JSON pointer suffix, referencing site's
/// RefNode kind)`.
type RefTarget = (usize, String, String, RefNode);

/// Whether `(sec_idx, suffix, node)` visits a sub-value or structural kind
/// other than the target section's native top-level [`section_entry_node`].
fn is_non_native_target(loc: SchemaLoc, sec_idx: usize, suffix: &str, node: RefNode) -> bool {
    if !suffix.is_empty() {
        return true;
    }
    loc.sections()
        .get(sec_idx)
        .is_some_and(|(_, section_key)| node != section_entry_node(loc, section_key))
}

#[doc(hidden)]
#[allow(missing_docs)]
pub fn lookup_component<'a>(
    container: &'a Map<String, Value>,
    loc: SchemaLoc,
    sec_idx: usize,
    name: &str,
) -> Option<&'a Value> {
    let (_, section_key) = loc.sections().get(sec_idx)?;
    container
        .get(*section_key)
        .and_then(Value::as_object)
        .and_then(|m| m.get(name))
}

fn lookup_component_mut<'a>(
    container: &'a mut Map<String, Value>,
    loc: SchemaLoc,
    sec_idx: usize,
    name: &str,
) -> Option<&'a mut Value> {
    let (_, section_key) = loc.sections().get(sec_idx)?;
    container
        .get_mut(*section_key)
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(name))
}

/// Prunes the `$ref`-able `sections` of `container` to the components
/// transitively reachable from `roots` (and served-GVK definitions in the
/// first section, plus v3 `securitySchemes`): a fixed point over every `$ref`
/// of every kept component, walking pointer-suffix / cross-section targets
/// under the referencing site's [`RefNode`] kind while leaving unreferenced
/// literal payloads untouched. Returns one pruned map per section (`None`
/// for a section `container` lacks).
fn prune_sections(
    container: &Map<String, Value>,
    loc: SchemaLoc,
    roots: &Value,
    served: &BTreeSet<(String, String, String)>,
) -> Vec<Option<Map<String, Value>>> {
    let sections = loc.sections();
    let maps: Vec<Option<&Map<String, Value>>> = sections
        .iter()
        .map(|(_, k)| container.get(*k).and_then(Value::as_object))
        .collect();
    let mut keep: Vec<BTreeSet<String>> = vec![BTreeSet::new(); sections.len()];
    let mut visited: BTreeSet<RefTarget> = BTreeSet::new();
    let mut queue: Vec<RefTarget> = Vec::new();
    visit_refs(roots, loc, RefNode::Paths, &mut |r, caller_node| {
        if let Some((i, name, suffix)) = resolve_pointer(sections, r) {
            queue.push((i, name, suffix, caller_node));
        }
    });
    if let Some(Some(defs)) = maps.first() {
        for (name, d) in *defs {
            if d.get(GVK_EXT).and_then(|g| trim_gvks(g, served)).is_some() {
                queue.push((0, name.clone(), String::new(), RefNode::Schema));
            }
        }
    }
    // OpenAPI 3.0 `components.securitySchemes` are referenced by name from
    // `security` requirements rather than `$ref`, so keep all entries and
    // walk them as `RefNode::SecurityScheme` to retain any `$ref`s they carry.
    if loc == SchemaLoc::V3 {
        if let Some(sec_idx) = sections.iter().position(|(_, k)| *k == "securitySchemes") {
            if let Some(Some(schemes)) = maps.get(sec_idx) {
                for name in schemes.keys() {
                    queue.push((
                        sec_idx,
                        name.clone(),
                        String::new(),
                        RefNode::SecurityScheme,
                    ));
                }
            }
        }
    }
    while let Some((i, name, suffix, node)) = queue.pop() {
        let Some(Some(m)) = maps.get(i) else {
            continue;
        };
        let Some(d) = m.get(&name) else {
            continue;
        };
        if !visited.insert((i, name.clone(), suffix.clone(), node)) {
            continue;
        }
        let Some((_, section_key)) = sections.get(i) else {
            continue;
        };
        let native_node = section_entry_node(loc, section_key);
        if let Some(k) = keep.get_mut(i) {
            if k.insert(name.clone()) && (!suffix.is_empty() || node != native_node) {
                queue.push((i, name, String::new(), native_node));
            }
        }
        let Some(target) = resolve_json_pointer(d, &suffix) else {
            continue;
        };
        visit_refs(target, loc, node, &mut |r, caller_node| {
            if let Some((ti, tname, tsuffix)) = resolve_pointer(sections, r) {
                queue.push((ti, tname, tsuffix, caller_node));
            }
        });
    }
    maps.iter()
        .zip(keep)
        .enumerate()
        .map(|(i, (m, names))| {
            let m = (*m)?;
            let mut out = Map::new();
            for name in names {
                let Some(d) = m.get(&name) else {
                    continue;
                };
                let mut d = d.clone();
                if i == 0 {
                    if let Value::Object(o) = &mut d {
                        if let Some(g) = o.remove(GVK_EXT) {
                            if let Some(t) = trim_gvks(&g, served) {
                                o.insert(GVK_EXT.to_owned(), t);
                            }
                        }
                    }
                }
                out.insert(name, d);
            }
            Some(out)
        })
        .collect()
}

/// `(group, version)` of a v2 / v3 path key (`/api/v1/...`,
/// `/apis/apps/v1/...`).
fn path_gv(path: &str) -> Option<(&str, &str)> {
    let segs = split(path);
    match segs.as_slice() {
        ["api", v, ..] => Some(("", v)),
        ["apis", g, v, ..] => Some((g, v)),
        _ => None,
    }
}

/// Whether `media` (a `consumes` entry or `requestBody.content` key) is a
/// PATCH body the REST handler accepts ([`crate::catalog::PATCH_MEDIA_TYPES`]).
fn patch_media_served(media: &str) -> bool {
    let base = media.split(';').next().unwrap_or("").trim();
    crate::catalog::PATCH_MEDIA_TYPES
        .iter()
        .any(|m| m.eq_ignore_ascii_case(base))
}

/// Document context a bundled PATCH operation can inherit from outside its
/// path item: the OpenAPI version, the full document for resolving local
/// `$ref` pointers (path items and v3 `requestBody`), plus the Swagger 2.0
/// root `consumes`.
#[derive(Clone, Copy)]
struct PatchScope<'a> {
    /// OpenAPI version (`V2` or `V3`).
    loc: SchemaLoc,
    /// Full OpenAPI document (v2 or v3) used to resolve local `#/...` JSON
    /// Pointer `$ref`s across any section, path, or pointer suffix.
    doc: Option<&'a Value>,
    /// Swagger 2.0 document-level `consumes`.
    root_consumes: Option<&'a Vec<Value>>,
}

/// Decodes a local URI-fragment `$ref` (`"#"` or `"#/..."`) into its
/// percent-decoded RFC 6901 JSON Pointer (`""` or `"/..."`), rejecting
/// malformed percent escapes and invalid RFC 6901 `~` escapes.
#[doc(hidden)]
#[allow(missing_docs)]
pub fn decode_local_pointer(r: &str) -> Option<String> {
    let fragment = r.strip_prefix('#')?;
    let pointer = percent_decode(fragment)?;
    if pointer.is_empty() {
        return Some(pointer);
    }
    let rest = pointer.strip_prefix('/')?;
    for raw_tok in rest.split('/') {
        unescape_pointer(raw_tok)?;
    }
    Some(pointer)
}

/// Follows local JSON Pointer `$ref`s (`"#"` / `"#/..."`, percent-decoded and
/// RFC 6901 unescaped) starting at `val` against the full document `doc`.
/// Tracks every visited normalized JSON Pointer so any acyclic chain across
/// any document path, component section, or pointer suffix resolves to its
/// final target, while any cycle, external ref, malformed escape, or dangling
/// pointer returns `None`.
#[doc(hidden)]
#[allow(missing_docs)]
pub fn resolve_local_ref<'a>(val: &'a Value, doc: Option<&'a Value>) -> Option<&'a Value> {
    let mut cur = val;
    let mut visited = BTreeSet::new();
    loop {
        let Some(r) = cur.get("$ref").and_then(Value::as_str) else {
            return Some(cur);
        };
        let pointer = decode_local_pointer(r)?;
        if !visited.insert(pointer.clone()) {
            return None;
        }
        cur = resolve_json_pointer(doc?, &pointer)?;
    }
}

/// Follows a v3 `requestBody` through any local JSON Pointer `$ref` chain
/// (bare `#/components/requestBodies/<name>`, non-`requestBodies` component
/// pointers with RFC 6901 suffixes such as
/// `#/components/examples/PatchBody/value`, or any other local `#/...`
/// pointer) to its target Request Body Object. Returns `None` on cycles,
/// external or dangling refs, malformed escapes, non-object targets, or
/// targets with a non-object `content` field.
#[doc(hidden)]
#[allow(missing_docs)]
pub fn resolve_request_body<'a>(body: &'a Value, doc: Option<&'a Value>) -> Option<&'a Value> {
    resolve_local_ref(body, doc).filter(|v| {
        v.as_object()
            .is_some_and(|m| m.get("content").is_none_or(Value::is_object))
    })
}

/// Materializes a `$ref`'d Path Item Object when following its local `$ref`
/// chain against `doc` reaches an object-typed `"patch"` operation, overlaying
/// non-`"$ref"` sibling fields along the chain so `restrict_patch` can filter
/// PATCH media types without mutating a shared component.
fn resolve_patch_path_item(item: &Value, doc: Option<&Value>) -> Option<Value> {
    let Value::Object(root_map) = item else {
        return None;
    };
    root_map.get("$ref").and_then(Value::as_str)?;
    let mut chain: Vec<&Map<String, Value>> = vec![root_map];
    let mut visited = BTreeSet::new();
    let mut cur = item;
    while let Some(r) = cur.get("$ref").and_then(Value::as_str) {
        let pointer = decode_local_pointer(r)?;
        if !visited.insert(pointer.clone()) {
            return None;
        }
        cur = resolve_json_pointer(doc?, &pointer)?;
        let Value::Object(m) = cur else {
            return None;
        };
        chain.push(m);
    }
    if !chain
        .iter()
        .any(|m| m.get("patch").is_some_and(Value::is_object))
    {
        return None;
    }
    let mut merged = Map::new();
    for m in chain.into_iter().rev() {
        for (k, v) in m {
            if k != "$ref" {
                merged.insert(k.clone(), v.clone());
            }
        }
    }
    Some(Value::Object(merged))
}

/// Restricts a single PATCH Operation Object's request media types (`consumes`
/// in v2, `requestBody.content` in v3), validating any inlined v3
/// `requestBody` with the actual `gnostic_v3` encoder before installing it so
/// a malformed example target never breaks protobuf encoding.
fn restrict_patch_op(op: &mut Map<String, Value>, scope: PatchScope<'_>) {
    if let Some(root) = scope.root_consumes {
        if !op.contains_key("consumes") {
            op.insert("consumes".to_owned(), Value::Array(root.clone()));
        }
    }
    if let Some(Value::Array(c)) = op.get_mut("consumes") {
        c.retain(|t| t.as_str().is_some_and(patch_media_served));
    }
    if scope.loc == SchemaLoc::V3 {
        if op
            .get("requestBody")
            .is_some_and(|b| b.get("$ref").and_then(Value::as_str).is_some())
        {
            if let Some(mut candidate) = op
                .get("requestBody")
                .and_then(|b| resolve_request_body(b, scope.doc))
                .cloned()
            {
                if let Some(Value::Object(content)) = candidate.get_mut("content") {
                    content.retain(|t, _| patch_media_served(t));
                }
                if super::gnostic_v3::validate_request_body(&candidate) {
                    op.insert("requestBody".to_owned(), candidate);
                }
            }
        } else if let Some(Value::Object(content)) =
            op.get_mut("requestBody").and_then(|b| b.get_mut("content"))
        {
            content.retain(|t, _| patch_media_served(t));
        }
    }
}

/// Restricts a bundled path item's PATCH request media types — v2
/// `consumes`, v3 `requestBody.content` — to what the handler accepts, so
/// a bundle never advertises server-side apply
/// (`application/apply-patch+cbor`, `…+cbor`) before it is served. What
/// the operation would inherit is materialized on it first: a `$ref`'d path
/// item containing a `patch` operation (validated with the actual `gnostic`
/// encoder before replacing the `$ref`), the v2 root `consumes` when it has
/// none, and any local `$ref` target of v3 `requestBody` (inlined only when
/// the filtered result passes `gnostic_v3::validate_request_body`, so a
/// non-PATCH operation sharing the component keeps every media type and
/// malformed example values never break encoding).
fn restrict_patch(item: &mut Value, scope: PatchScope<'_>) {
    if let Some(mut candidate) = resolve_patch_path_item(item, scope.doc) {
        if let Some(Value::Object(op)) = candidate.get_mut("patch") {
            restrict_patch_op(op, scope);
        }
        let valid = match scope.loc {
            SchemaLoc::V2 => super::gnostic::validate_path_item(&candidate),
            SchemaLoc::V3 => super::gnostic_v3::validate_path_item(&candidate),
        };
        if valid {
            *item = candidate;
            return;
        }
    }
    if let Some(Value::Object(op)) = item.get_mut("patch") {
        restrict_patch_op(op, scope);
    }
}

/// If `r` is a valid local JSON Pointer targeting `#/paths/<path_key><rest>`,
/// returns `(unescaped path_key, raw_rest)` where `raw_rest` is `""` or
/// `"/<still-~-escaped tokens>"` (with percent-encoding already decoded).
fn parse_paths_ref(r: &str) -> Option<(String, String)> {
    let pointer = decode_local_pointer(r)?;
    let after_slash = pointer.strip_prefix('/')?;
    let (tok0, after_tok0) = after_slash.split_once('/')?;
    if unescape_pointer(tok0).as_deref() != Some("paths") {
        return None;
    }
    let (tok1, rest) = after_tok0
        .split_once('/')
        .map_or((after_tok0, String::new()), |(p, s)| (p, format!("/{s}")));
    let path_key = unescape_pointer(tok1)?;
    Some((path_key, rest))
}

/// Strips one leading RFC 6901 token from `pointer` (`"/tok/..."`) if it
/// unescapes to `expected`, returning the remaining suffix (`""` or `"/..."`).
fn strip_pointer_token(pointer: &str, expected: &str) -> Option<String> {
    let after = pointer.strip_prefix('/')?;
    let (tok, rest) = after
        .split_once('/')
        .map_or((after, String::new()), |(t, s)| (t, format!("/{s}")));
    (unescape_pointer(tok).as_deref() == Some(expected)).then_some(rest)
}

fn append_pointer_suffix(base_ref: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        base_ref.to_owned()
    } else {
        format!("{base_ref}{}", percent_encode_fragment(suffix))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PreservedKind {
    V3RequestBody,
    V3PatchOp,
    V3PathItem,
    V2PatchOp,
    V2PathItem,
}

impl PreservedKind {
    const fn section_key(self) -> &'static str {
        match self {
            Self::V3RequestBody => "requestBodies",
            Self::V3PatchOp | Self::V3PathItem => "examples",
            Self::V2PatchOp | Self::V2PathItem => "definitions",
        }
    }

    const fn base_name(self) -> &'static str {
        match self {
            Self::V3RequestBody => "patch_requestBody",
            Self::V3PatchOp | Self::V2PatchOp => "patch_operation",
            Self::V3PathItem | Self::V2PathItem => "patch_pathItem",
        }
    }

    fn wrap_entry(self, orig: &Value) -> Value {
        match self {
            Self::V3RequestBody => orig.clone(),
            Self::V3PatchOp | Self::V3PathItem => {
                let mut m = Map::new();
                m.insert("value".to_owned(), orig.clone());
                Value::Object(m)
            }
            Self::V2PatchOp | Self::V2PathItem => {
                let mut m = Map::new();
                m.insert("type".to_owned(), Value::String("object".to_owned()));
                m.insert("example".to_owned(), orig.clone());
                Value::Object(m)
            }
        }
    }

    fn base_ref(self, name: &str) -> String {
        let escaped = percent_encode_fragment(&escape_pointer(name));
        match self {
            Self::V3RequestBody => format!("#/components/requestBodies/{escaped}"),
            Self::V3PatchOp | Self::V3PathItem => {
                format!("#/components/examples/{escaped}/value")
            }
            Self::V2PatchOp | Self::V2PathItem => format!("#/definitions/{escaped}/example"),
        }
    }
}

struct PatchRefRedirector<'a> {
    doc: &'a Value,
    loc: SchemaLoc,
    orig_paths: &'a Map<String, Value>,
    /// Pre-rewrite snapshot of `container` before this pass mutates any
    /// component in place, so reachability decisions are independent of
    /// queue processing order.
    orig_container: &'a Map<String, Value>,
    mutated_paths: BTreeMap<String, Value>,
    used_names: BTreeMap<&'static str, BTreeSet<String>>,
    preserved_refs: BTreeMap<(PreservedKind, String), String>,
    pending: Vec<(&'static str, String, Value)>,
    /// `(section, name)` of every component this pass generated (walked in
    /// place, never copied).
    generated: BTreeSet<(&'static str, String)>,
    /// `(decoded literal target pointer, site node)` -> the `$ref` of its
    /// typed copy (a component literal or one anywhere in the document).
    copies: BTreeMap<(String, RefNode), String>,
}

impl PatchRefRedirector<'_> {
    fn preserve(&mut self, kind: PreservedKind, path_key: &str, orig: &Value) -> String {
        let key = (kind, path_key.to_owned());
        if let Some(existing) = self.preserved_refs.get(&key) {
            return existing.clone();
        }
        let section_key = kind.section_key();
        let used = self.used_names.entry(section_key).or_default();
        let mut cand = format!("{}__orig", kind.base_name());
        let mut n = 2_usize;
        while !used.insert(cand.clone()) {
            cand = format!("{}__orig_{n}", kind.base_name());
            n += 1;
        }
        let base_ref = kind.base_ref(&cand);
        self.generated.insert((section_key, cand.clone()));
        self.pending
            .push((section_key, cand, kind.wrap_entry(orig)));
        self.preserved_refs.insert(key, base_ref.clone());
        base_ref
    }

    /// Whether the component target `t` is not natively walked as its
    /// caller's site type: a literal such as `#/components/examples/User/value`
    /// or a grammar-type mismatch such as an `examples` map (`ExampleMap`)
    /// referenced as a `Schema`.
    fn is_literal(&self, container: &Map<String, Value>, t: &RefTarget) -> bool {
        let (i, name, suffix, site) = t;
        let Some((_, section)) = self.loc.sections().get(*i) else {
            return false;
        };
        !self.generated.contains(&(*section, name.clone()))
            && lookup_component(container, self.loc, *i, name).is_some_and(|c| {
                let native = section_entry_node(self.loc, section);
                node_along(c, self.loc, native, suffix) != Some(*site)
            })
    }

    /// The literal target of the `$ref` `r` from a `site` site — its
    /// decoded pointer and value — when the walk never visits that value
    /// as `site`: a component literal ([`Self::is_literal`], e.g.
    /// `#/components/examples/User/value` used as a Schema) or one anywhere
    /// else in the FULL document, resolved against the original document
    /// (e.g. a retained GET response's `.../content/<mt>/example` used as a
    /// Schema). `None`: a natively walked (or dangling) target.
    fn literal_target<'s>(
        &'s self,
        container: &'s Map<String, Value>,
        r: &str,
        site: RefNode,
    ) -> Option<(String, &'s Value)> {
        let ptr = decode_local_pointer(r).filter(|p| !p.is_empty())?;
        if let Some((i, name, suffix)) = resolve_pointer(self.loc.sections(), r) {
            let t = (i, name, suffix, site);
            if !self.is_literal(container, &t) {
                return None;
            }
            let v = lookup_component(container, self.loc, t.0, &t.1)
                .and_then(|c| resolve_json_pointer(c, &t.2))?;
            return Some((ptr, v));
        }
        if walked_node_at(self.doc, self.loc, &[], &ptr) == Some(site) {
            return None;
        }
        resolve_json_pointer(self.doc, &ptr).map(|v| (ptr, v))
    }

    /// Whether `v`, read as `node` (and transitively through both literal
    /// targets and native component/document references, breaking cycles by
    /// `(decoded_pointer, caller_type)`), refers into a mutated PATCH path.
    fn reaches_mutated(&self, container: &Map<String, Value>, v: &Value, node: RefNode) -> bool {
        let mut stack: Vec<(String, RefNode)> = Vec::new();
        let mut seen: BTreeSet<(String, RefNode)> = BTreeSet::new();
        let mut cur = Some((v, node));
        while let Some((v, node)) = cur.take() {
            let mut hit = false;
            visit_refs(v, self.loc, node, &mut |r, site| {
                if parse_paths_ref(r).is_some_and(|(p, _)| self.mutated_paths.contains_key(&p)) {
                    hit = true;
                } else {
                    stack.push((r.to_owned(), site));
                }
            });
            if hit {
                return true;
            }
            while let Some((r, site)) = stack.pop() {
                if let Some(ptr) = decode_local_pointer(&r).filter(|p| !p.is_empty()) {
                    // Always resolve against the immutable pre-rewrite state
                    // (`self.orig_container` for components, `self.doc` for
                    // path/document targets) so an earlier in-place rewrite of
                    // a shared component cannot hide a mutated PATCH dependency.
                    let next_target =
                        if let Some((i, name, suffix)) = resolve_pointer(self.loc.sections(), &r) {
                            lookup_component(self.orig_container, self.loc, i, &name)
                                .or_else(|| lookup_component(container, self.loc, i, &name))
                                .and_then(|c| resolve_json_pointer(c, &suffix))
                        } else {
                            resolve_json_pointer(self.doc, &ptr)
                        };
                    if let Some(next) = next_target {
                        if seen.insert((ptr, site)) {
                            cur = Some((next, site));
                            break;
                        }
                    }
                }
            }
        }
        false
    }

    /// Whether the component literal `t` ([`Self::is_literal`]), read as
    /// its site's type, reaches a mutated PATCH path.
    fn literal_reaches_mutated(&self, container: &Map<String, Value>, t: &RefTarget) -> bool {
        self.is_literal(container, t)
            && lookup_component(container, self.loc, t.0, &t.1)
                .and_then(|c| resolve_json_pointer(c, &t.2))
                .is_some_and(|v| self.reaches_mutated(container, v, t.3))
    }

    /// Stages typed copies for the `$ref`s of `v` (walked as `node`): a
    /// literal target ([`Self::literal_target`]: a component literal, or a
    /// literal anywhere in the full document such as a retained GET
    /// response's inline `example`) reaching a mutated PATCH path is copied
    /// into the component section of its site's type ([`copy_home`]) —
    /// where its PATCH `$ref`s are redirected — while the literal stays
    /// byte-for-byte. Copies are keyed by `(decoded pointer, site type)`;
    /// [`Self::rewrite`] then points the site at the copy.
    fn stage_copies(&mut self, container: &Map<String, Value>, v: &Value, node: RefNode) {
        let mut refs = Vec::new();
        visit_refs(v, self.loc, node, &mut |r, site| {
            refs.push((r.to_owned(), site));
        });
        let sections = self.loc.sections();
        for (r, site) in refs {
            let r = self.redirect_ref(&r).unwrap_or(r);
            let Some((ptr, val)) = self.literal_target(container, &r, site) else {
                continue;
            };
            let key = (ptr, site);
            if self.copies.contains_key(&key) || !self.reaches_mutated(container, val, site) {
                continue;
            }
            let Some(h) = copy_home(self.loc, site) else {
                continue;
            };
            let val = val.clone();
            let used = self.used_names.entry(h.section).or_default();
            let mut cand = h.base.to_owned();
            let mut n = 2_usize;
            while !used.insert(cand.clone()) {
                cand = format!("{}_{n}", h.base);
                n += 1;
            }
            let (entry, base_ref) = match (h.path_item, self.loc) {
                (true, SchemaLoc::V2) => (
                    PreservedKind::V2PathItem.wrap_entry(&val),
                    PreservedKind::V2PathItem.base_ref(&cand),
                ),
                (true, SchemaLoc::V3) => (
                    PreservedKind::V3PathItem.wrap_entry(&val),
                    PreservedKind::V3PathItem.base_ref(&cand),
                ),
                (false, _) => {
                    let prefix = sections
                        .iter()
                        .find(|(_, k)| *k == h.section)
                        .map_or("", |(p, _)| p);
                    let esc = percent_encode_fragment(&escape_pointer(&cand));
                    (val, format!("{prefix}{esc}"))
                }
            };
            self.generated.insert((h.section, cand.clone()));
            self.pending.push((h.section, cand, entry));
            self.copies.insert(key, base_ref);
        }
    }

    /// Redirects the `$ref` `r` of a `site` site: into the unfiltered
    /// original of a mutated PATCH target, or to its typed copy
    /// ([`Self::stage_copies`]).
    fn rewrite(&mut self, r: &mut String, site: RefNode) {
        if let Some(new_r) = self.redirect_ref(r) {
            *r = new_r;
        }
        if let Some(ptr) = decode_local_pointer(r) {
            if let Some(copy) = self.copies.get(&(ptr, site)) {
                r.clone_from(copy);
            }
        }
    }

    fn drain_pending(&mut self, container: &mut Map<String, Value>) {
        for (section_key, name, val) in self.pending.drain(..) {
            let entry = container
                .entry(section_key.to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Value::Object(map) = entry {
                map.insert(name, val);
            }
        }
    }

    fn redirect_v3_request_body(&mut self, path_key: &str, sub_suffix: &str) -> Option<String> {
        let orig_rb = self
            .orig_paths
            .get(path_key)?
            .get("patch")
            .and_then(|op| op.get("requestBody"))?;
        let new_rb = self
            .mutated_paths
            .get(path_key)?
            .get("patch")
            .and_then(|op| op.get("requestBody"));
        if Some(orig_rb) == new_rb {
            return None;
        }
        let resolves_directly = resolve_json_pointer(orig_rb, sub_suffix).is_some();
        let can_forward_ref = orig_rb.get("$ref").and_then(Value::as_str).is_some()
            && (sub_suffix.is_empty()
                || (!resolves_directly
                    && resolve_local_ref(orig_rb, Some(self.doc))
                        .and_then(|v| resolve_json_pointer(v, sub_suffix))
                        .is_some()));
        if !resolves_directly && !can_forward_ref {
            return None;
        }
        if can_forward_ref {
            let mut cur_path = path_key.to_owned();
            let mut visited = BTreeSet::new();
            visited.insert(cur_path.clone());
            let mut acc_suffix = sub_suffix.to_owned();
            while let Some(cur_orig_rb) = self
                .orig_paths
                .get(&cur_path)
                .and_then(|it| it.get("patch"))
                .and_then(|op| op.get("requestBody"))
            {
                let Some(target_ref) = cur_orig_rb.get("$ref").and_then(Value::as_str) else {
                    let base = self.preserve(PreservedKind::V3RequestBody, &cur_path, cur_orig_rb);
                    return Some(append_pointer_suffix(&base, &acc_suffix));
                };
                if let Some((next_p, next_rest)) = parse_paths_ref(target_ref) {
                    if self.mutated_paths.contains_key(&next_p) {
                        if let Some(next_sub) = strip_pointer_token(&next_rest, "patch")
                            .and_then(|r| strip_pointer_token(&r, "requestBody"))
                        {
                            if visited.insert(next_p.clone()) {
                                if !next_sub.is_empty() {
                                    acc_suffix = format!("{next_sub}{acc_suffix}");
                                }
                                cur_path = next_p;
                                continue;
                            }
                            break;
                        }
                    }
                }
                return Some(self.resolve_forwarded_suffix(target_ref, &acc_suffix));
            }
        }
        let base = self.preserve(PreservedKind::V3RequestBody, path_key, orig_rb);
        Some(append_pointer_suffix(&base, sub_suffix))
    }

    /// Resolves `target_ref` + `suffix`: when `suffix` is non-empty and
    /// `target_ref` points to an intermediate `$ref` alias that does not
    /// directly hold `suffix`, follows local `$ref` hops until reaching the
    /// object that actually contains `suffix`.
    fn resolve_forwarded_suffix(&self, target_ref: &str, suffix: &str) -> String {
        if suffix.is_empty() {
            return target_ref.to_owned();
        }
        let mut cur_ref = target_ref.to_owned();
        let mut visited = BTreeSet::new();
        while let Some(ptr) = decode_local_pointer(&cur_ref) {
            if !visited.insert(ptr.clone()) {
                break;
            }
            let Some(val) = resolve_json_pointer(self.doc, &ptr) else {
                break;
            };
            if resolve_json_pointer(val, suffix).is_some() {
                break;
            }
            let Some(next) = val.get("$ref").and_then(Value::as_str) else {
                break;
            };
            next.clone_into(&mut cur_ref);
        }
        append_pointer_suffix(&cur_ref, suffix)
    }

    fn forward_pure_path_item_ref(&mut self, path_key: &str) -> Option<String> {
        let mut cur_path = path_key.to_owned();
        let mut visited = BTreeSet::new();
        visited.insert(cur_path.clone());
        loop {
            let orig_item = self.orig_paths.get(&cur_path)?;
            let Some(target_ref) = orig_item
                .as_object()
                .filter(|o| o.len() == 1)
                .and_then(|o| o.get("$ref"))
                .and_then(Value::as_str)
            else {
                let kind = match self.loc {
                    SchemaLoc::V2 => PreservedKind::V2PathItem,
                    SchemaLoc::V3 => PreservedKind::V3PathItem,
                };
                return Some(self.preserve(kind, &cur_path, orig_item));
            };
            if let Some((next_p, next_rest)) = parse_paths_ref(target_ref) {
                if next_rest.is_empty() && self.mutated_paths.contains_key(&next_p) {
                    if visited.insert(next_p.clone()) {
                        cur_path = next_p;
                        continue;
                    }
                    return None;
                }
            }
            return Some(target_ref.to_owned());
        }
    }

    fn redirect_ref(&mut self, r: &str) -> Option<String> {
        let (path_key, rest) = parse_paths_ref(r)?;
        if !self.mutated_paths.contains_key(&path_key) {
            return None;
        }
        if self.loc == SchemaLoc::V3 {
            if let Some(sub_suffix) = strip_pointer_token(&rest, "patch")
                .and_then(|s| strip_pointer_token(&s, "requestBody"))
            {
                return self.redirect_v3_request_body(&path_key, &sub_suffix);
            }
        }
        let orig_item = self.orig_paths.get(&path_key)?;
        let is_materialized_pure_ref = rest.is_empty()
            && orig_item.get("$ref").and_then(Value::as_str).is_some()
            && self
                .mutated_paths
                .get(&path_key)
                .is_some_and(|v| v.get("$ref").is_none())
            && orig_item.as_object().is_some_and(|o| o.len() == 1);
        if is_materialized_pure_ref {
            if let Some(forwarded) = self.forward_pure_path_item_ref(&path_key) {
                return Some(forwarded);
            }
        }
        let orig_target = resolve_json_pointer(orig_item, &rest)?;
        let new_item = self.mutated_paths.get(&path_key)?;
        if resolve_json_pointer(new_item, &rest) == Some(orig_target) {
            return None;
        }
        if let Some(patch_sub) = strip_pointer_token(&rest, "patch") {
            if let Some(orig_patch) = orig_item.get("patch") {
                let kind = match self.loc {
                    SchemaLoc::V2 => PreservedKind::V2PatchOp,
                    SchemaLoc::V3 => PreservedKind::V3PatchOp,
                };
                let base = self.preserve(kind, &path_key, orig_patch);
                return Some(append_pointer_suffix(&base, &patch_sub));
            }
        }
        let kind = match self.loc {
            SchemaLoc::V2 => PreservedKind::V2PathItem,
            SchemaLoc::V3 => PreservedKind::V3PathItem,
        };
        let base = self.preserve(kind, &path_key, orig_item);
        Some(append_pointer_suffix(&base, &rest))
    }
}

/// Redirects any reachable inbound non-PATCH `$ref` targeting a path item or
/// PATCH operation mutated by `restrict_patch` (such as
/// `#/paths/<escaped_p>/patch/requestBody` in v3 or
/// `#/paths/<escaped_p>/patch/...` in v2) to the unfiltered original target
/// (either forwarding through the original `$ref` or materializing an inline
/// original into a collision-free preserved component).
fn redirect_mutated_patch_refs(
    doc: &Value,
    loc: SchemaLoc,
    orig_paths: &Map<String, Value>,
    pruned_paths: &mut Map<String, Value>,
    webhooks: Option<&mut Value>,
    container: &mut Map<String, Value>,
    served: &BTreeSet<(String, String, String)>,
) {
    let mutated_paths: BTreeMap<String, Value> = pruned_paths
        .iter()
        .filter(|(p, new_v)| !p.starts_with("x-") && orig_paths.get(*p) != Some(*new_v))
        .map(|(p, new_v)| (p.clone(), new_v.clone()))
        .collect();
    if mutated_paths.is_empty() {
        return;
    }
    let mut used_names: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    for (_, section_key) in loc.sections() {
        if let Some(m) = container.get(*section_key).and_then(Value::as_object) {
            used_names.insert(*section_key, m.keys().cloned().collect());
        }
    }
    let orig_container = container.clone();
    let mut redir = PatchRefRedirector {
        doc,
        loc,
        orig_paths,
        orig_container: &orig_container,
        mutated_paths,
        used_names,
        preserved_refs: BTreeMap::new(),
        pending: Vec::new(),
        generated: BTreeSet::new(),
        copies: BTreeMap::new(),
    };
    let sections = loc.sections();
    let mut queue: Vec<RefTarget> = Vec::new();
    let mut visited: BTreeSet<RefTarget> = BTreeSet::new();
    let mut native_queued: Vec<BTreeSet<String>> = vec![BTreeSet::new(); sections.len()];

    for (p, item) in pruned_paths.iter_mut() {
        if !p.starts_with("x-") {
            redir.stage_copies(container, item, RefNode::PathItem);
            visit_refs_mut(item, loc, RefNode::PathItem, &mut |r, caller_node| {
                redir.rewrite(r, caller_node);
                if let Some((i, name, suffix)) = resolve_pointer(sections, r) {
                    queue.push((i, name, suffix, caller_node));
                }
            });
        }
    }
    if let Some(wh) = webhooks {
        redir.stage_copies(container, wh, RefNode::Paths);
        visit_refs_mut(wh, loc, RefNode::Paths, &mut |r, caller_node| {
            redir.rewrite(r, caller_node);
            if let Some((i, name, suffix)) = resolve_pointer(sections, r) {
                queue.push((i, name, suffix, caller_node));
            }
        });
    }
    redir.drain_pending(container);

    if let Some((_, schema_key)) = sections.first() {
        if let Some(defs) = container.get(*schema_key).and_then(Value::as_object) {
            for (name, d) in defs {
                if d.get(GVK_EXT).and_then(|g| trim_gvks(g, served)).is_some() {
                    queue.push((0, name.clone(), String::new(), RefNode::Schema));
                }
            }
        }
    }
    if loc == SchemaLoc::V3 {
        if let Some(sec_idx) = sections.iter().position(|(_, k)| *k == "securitySchemes") {
            if let Some(schemes) = container.get("securitySchemes").and_then(Value::as_object) {
                for name in schemes.keys() {
                    queue.push((
                        sec_idx,
                        name.clone(),
                        String::new(),
                        RefNode::SecurityScheme,
                    ));
                }
            }
        }
    }

    while let Some((sec_idx, name, suffix, node)) = queue.pop() {
        if !visited.insert((sec_idx, name.clone(), suffix.clone(), node)) {
            continue;
        }
        let Some((_, section_key)) = sections.get(sec_idx) else {
            continue;
        };
        let native_node = section_entry_node(loc, section_key);
        if let Some(seen) = native_queued.get_mut(sec_idx) {
            if seen.insert(name.clone()) && (!suffix.is_empty() || node != native_node) {
                queue.push((sec_idx, name.clone(), String::new(), native_node));
            }
        }
        // A literal reaching a mutated PATCH path is only ever copied
        // ([`PatchRefRedirector::stage_copies`]), never mutated in place.
        let t = (sec_idx, name.clone(), suffix.clone(), node);
        if redir.literal_reaches_mutated(container, &t) {
            continue;
        }
        if let Some(sub) = lookup_component(container, loc, sec_idx, &name)
            .and_then(|c| resolve_json_pointer(c, &suffix))
        {
            redir.stage_copies(container, sub, node);
        }
        if let Some(comp) = lookup_component_mut(container, loc, sec_idx, &name) {
            if let Some(sub) = resolve_json_pointer_mut(comp, &suffix) {
                visit_refs_mut(sub, loc, node, &mut |r, caller_node| {
                    redir.rewrite(r, caller_node);
                    if let Some((ti, tname, tsuffix)) = resolve_pointer(sections, r) {
                        queue.push((ti, tname, tsuffix, caller_node));
                    }
                });
            }
        }
        redir.drain_pending(container);
    }
}

/// Keeps served paths (and `x-` path extensions), dropping those of
/// group-versions installed after the bundle was loaded (regenerated
/// instead).
fn served_paths(snap: &dyn OpenApiCatalog, paths: &Map<String, Value>) -> Map<String, Value> {
    paths
        .iter()
        .filter(|(p, _)| {
            p.starts_with("x-")
                || (path_served(snap, p)
                    && path_gv(p).is_none_or(|(g, v)| !snap.openapi_overridden(g, v)))
        })
        .map(|(p, v)| (p.clone(), v.clone()))
        .collect()
}

/// `paths` with PATCH media types restricted to the served ones
/// ([`restrict_patch`]).
fn restrict_paths(paths: &Map<String, Value>, scope: PatchScope<'_>) -> Map<String, Value> {
    paths
        .iter()
        .map(|(p, v)| {
            let mut v = v.clone();
            if !p.starts_with("x-") {
                restrict_patch(&mut v, scope);
            }
            (p.clone(), v)
        })
        .collect()
}

/// The original path items `prune_paths` dropped (`x-` extensions aside).
fn removed_paths(orig: &Map<String, Value>, kept: &Map<String, Value>) -> Map<String, Value> {
    orig.iter()
        .filter(|(p, _)| !p.starts_with("x-") && !kept.contains_key(*p))
        .map(|(p, v)| (p.clone(), v.clone()))
        .collect()
}

/// The document `m` with only its served paths ([`served_paths`]), every
/// `$ref` of a retained part into a pruned (unserved) path re-homed from
/// the ORIGINAL path items ([`preserve_removed_path_refs`]). This runs
/// BEFORE PATCH media types are restricted: the PATCH `$ref` redirection
/// ([`redirect_mutated_patch_refs`]) then sees — and redirects — the refs
/// of the hoisted values too, while their original targets still exist,
/// and the PATCH preservation wrappers copy already re-homed values.
fn preserve_unserved_paths(
    snap: &dyn OpenApiCatalog,
    m: &Map<String, Value>,
    loc: SchemaLoc,
) -> Value {
    let empty = Map::new();
    let orig_paths = m.get("paths").and_then(Value::as_object).unwrap_or(&empty);
    let kept = served_paths(snap, orig_paths);
    let removed = removed_paths(orig_paths, &kept);
    let mut out = m.clone();
    out.insert("paths".to_owned(), Value::Object(kept));
    let mut whole = Value::Object(out);
    preserve_removed_path_refs(&mut whole, loc, &removed);
    whole
}

/// Prunes a Swagger 2.0 document to `snap`.
pub fn prune_v2(snap: &dyn OpenApiCatalog, doc: &Value) -> Value {
    let Value::Object(m) = doc else {
        return doc.clone();
    };
    let served = served_gvks(snap);
    let whole = preserve_unserved_paths(snap, m, SchemaLoc::V2);
    let empty = Map::new();
    let wm = whole.as_object().unwrap_or(&empty);
    let kept = wm.get("paths").and_then(Value::as_object).unwrap_or(&empty);
    let scope = PatchScope {
        loc: SchemaLoc::V2,
        doc: Some(&whole),
        root_consumes: wm.get("consumes").and_then(Value::as_array),
    };
    let mut pruned_paths = restrict_paths(kept, scope);
    let mut out: Map<String, Value> = wm
        .iter()
        .filter(|(k, _)| *k != "paths")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    redirect_mutated_patch_refs(
        &whole,
        SchemaLoc::V2,
        kept,
        &mut pruned_paths,
        None,
        &mut out,
        &served,
    );
    drop(whole);
    let paths = Value::Object(pruned_paths);
    let pruned = prune_sections(&out, SchemaLoc::V2, &paths, &served);
    out.insert("paths".to_owned(), paths);
    for ((_, key), section) in V2_SECTIONS.iter().zip(pruned) {
        if let Some(section) = section {
            out.insert((*key).to_owned(), Value::Object(section));
        }
    }
    if !out.contains_key("definitions") {
        out.insert("definitions".to_owned(), Value::Object(Map::new()));
    }
    Value::Object(out)
}

/// Prunes an OpenAPI 3.0 document to `snap`.
pub fn prune_v3(snap: &dyn OpenApiCatalog, doc: &Value) -> Value {
    let Value::Object(m) = doc else {
        return doc.clone();
    };
    let served = served_gvks(snap);
    let whole = preserve_unserved_paths(snap, m, SchemaLoc::V3);
    let empty = Map::new();
    let wm = whole.as_object().unwrap_or(&empty);
    let kept = wm.get("paths").and_then(Value::as_object).unwrap_or(&empty);
    let scope = PatchScope {
        loc: SchemaLoc::V3,
        doc: Some(&whole),
        root_consumes: None,
    };
    let mut pruned_paths = restrict_paths(kept, scope);
    let mut c = wm
        .get("components")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut webhooks = wm.get("webhooks").cloned();
    redirect_mutated_patch_refs(
        &whole,
        SchemaLoc::V3,
        kept,
        &mut pruned_paths,
        webhooks.as_mut(),
        &mut c,
        &served,
    );
    let Value::Object(mut out) = whole else {
        return doc.clone();
    };
    out.remove("components");
    if let Some(w) = webhooks {
        out.insert("webhooks".to_owned(), w);
    }
    let paths = Value::Object(pruned_paths);
    let pruned = prune_sections(&c, SchemaLoc::V3, &paths, &served);
    for ((_, key), section) in V3_SECTIONS.iter().zip(pruned) {
        if let Some(section) = section {
            c.insert((*key).to_owned(), Value::Object(section));
        }
    }
    if !c.contains_key("schemas") {
        c.insert("schemas".to_owned(), Value::Object(Map::new()));
    }
    out.insert("paths".to_owned(), paths);
    out.insert("components".to_owned(), Value::Object(c));
    Value::Object(out)
}

/// The resources of `group/version` in `snap` that `doc` (v2 or v3) has no
/// path for (installed before the bundle was loaded but missing from it).
pub fn missing_resources(
    snap: &dyn OpenApiCatalog,
    doc: &Value,
    group: &str,
    version: &str,
) -> BTreeSet<String> {
    let base = if group.is_empty() {
        format!("/api/{version}")
    } else {
        format!("/apis/{group}/{version}")
    };
    let paths = doc.get("paths").and_then(Value::as_object);
    let has = |prefix: &str| {
        paths.is_some_and(|p| {
            p.keys().any(|k| {
                k.strip_prefix(prefix)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
        })
    };
    snap.version(group, version)
        .map(|vi| {
            vi.resources
                .iter()
                .filter(|r| {
                    !has(&format!("{base}/{}", r.resource))
                        && !has(&format!("{base}/namespaces/{{namespace}}/{}", r.resource))
                })
                .map(|r| r.resource.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// The plural a bundled path of `base` (`/apis/{group}/{version}`, with or
/// without the leading `/`) addresses: collection, item, subresource and
/// `watch` forms, cluster-scoped or namespaced. The namespace parameter is
/// matched by segment position (`namespaces/{<any name>}/<next>`, so
/// `{ns}`, `{name}` and `{namespace}` templates of one endpoint resolve
/// alike) **and** by catalog scope: `<next>` must be a namespaced resource
/// of the group-version (`namespaced`). Anything else under `namespaces/`
/// addresses the `namespaces` resource itself — e.g. the core `Namespace`
/// item's `/api/v1/namespaces/{name}/status` or `/finalize`.
fn path_plural<'p>(
    path: &'p str,
    base: &str,
    namespaced: impl Fn(&str) -> bool,
) -> Option<&'p str> {
    let rest = path
        .trim_start_matches('/')
        .strip_prefix(base.trim_start_matches('/'))?;
    let rest = rest
        .strip_prefix("/watch")
        .filter(|r| r.starts_with('/'))
        .unwrap_or(rest);
    let mut segs = rest.strip_prefix('/')?.split('/');
    let first = segs.next()?;
    if first == "namespaces" {
        let mut ahead = segs.clone();
        if let (Some(param), Some(plural)) = (ahead.next(), ahead.next()) {
            let templated = param.len() > 2 && param.starts_with('{') && param.ends_with('}');
            if templated && !plural.is_empty() && namespaced(plural) {
                return Some(plural);
            }
        }
    }
    Some(first)
}

/// Removes every bundled path (v2 or v3) of the live custom resources of
/// `group/version` — resources carrying a schema ([`crate::catalog::ResourceInfo::schema`]):
/// a CRD served next to bundled built-ins is always regenerated from its
/// live definition (schema, `/status`, `/scale`), never served from a
/// stale bundle capture. Returns the definition names the regenerated
/// kinds own (they replace bundled ones of the same name); built-in paths
/// stay untouched, and every `$ref` a retained part of the document makes
/// into a removed path is kept resolvable ([`preserve_removed_path_refs`]).
pub fn drop_live_crd_paths(
    snap: &dyn OpenApiCatalog,
    doc: &mut Value,
    group: &str,
    version: &str,
) -> Vec<String> {
    let Some(vi) = snap.version(group, version) else {
        return Vec::new();
    };
    let live: Vec<_> = vi.resources.iter().filter(|r| r.schema.is_some()).collect();
    if live.is_empty() {
        return Vec::new();
    }
    let base = if group.is_empty() {
        format!("/api/{version}")
    } else {
        format!("/apis/{group}/{version}")
    };
    let loc = if doc.get("swagger").is_some() {
        SchemaLoc::V2
    } else {
        SchemaLoc::V3
    };
    let mut removed = Map::new();
    if let Some(Value::Object(paths)) = doc.get_mut("paths") {
        let namespaced = |pl: &str| {
            vi.resources
                .iter()
                .any(|r| r.namespaced && r.resource == pl)
        };
        let gone: Vec<String> = paths
            .keys()
            .filter(|p| {
                path_plural(p, &base, namespaced)
                    .is_some_and(|pl| live.iter().any(|r| r.resource == pl))
            })
            .cloned()
            .collect();
        for p in gone {
            if let Some(v) = paths.remove(&p) {
                removed.insert(p, v);
            }
        }
    }
    preserve_removed_path_refs(doc, loc, &removed);
    live.iter()
        .flat_map(|r| super::paths::cr_definition_names(group, version, r))
        .collect()
}

/// Where a `$ref` into a removed path item is re-homed: the component
/// section (inside the v2 document / v3 `components`), the base name, the
/// pointer (from the path item) of the value hoisted, and whether that
/// value is wrapped as a whole path item.
struct Hoist {
    section: &'static str,
    base: &'static str,
    at: String,
    rest: String,
    path_item: bool,
}

/// How the target `rest` (a pointer into a removed path item) is re-homed:
/// an operation's (or the item's) response / parameter / v3 request body
/// becomes a component of that type; anything else re-homes the whole path
/// item (wrapped like the PATCH preservation, [`PreservedKind`]).
fn hoist_for(loc: SchemaLoc, rest: &str) -> Hoist {
    let toks: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
    let pointer = |t: &[&str]| {
        t.iter().fold(String::new(), |mut acc, t| {
            acc.push('/');
            acc.push_str(t);
            acc
        })
    };
    let typed = |n: usize, section: &'static str, base: &'static str| Hoist {
        section,
        base,
        at: pointer(toks.get(..n).unwrap_or_default()),
        rest: pointer(toks.get(n..).unwrap_or_default()),
        path_item: false,
    };
    match (loc, toks.as_slice()) {
        (_, [_, "responses", _, ..]) => typed(3, "responses", "crd_preserved_response"),
        (_, ["parameters", _, ..]) => typed(2, "parameters", "crd_preserved_parameter"),
        (_, [_, "parameters", _, ..]) => typed(3, "parameters", "crd_preserved_parameter"),
        (SchemaLoc::V3, [_, "requestBody", ..]) => {
            typed(2, "requestBodies", "crd_preserved_requestBody")
        }
        (SchemaLoc::V3, _) => Hoist {
            section: "examples",
            base: "crd_preserved_pathItem",
            at: String::new(),
            rest: rest.to_owned(),
            path_item: true,
        },
        (SchemaLoc::V2, _) => Hoist {
            section: "definitions",
            base: "crd_preserved_pathItem",
            at: String::new(),
            rest: rest.to_owned(),
            path_item: true,
        },
    }
}

/// `(path key, pointer into its item)` when `r` points into a path item of
/// `removed` (resolving against its original value).
fn into_removed(removed: &Map<String, Value>, r: &str) -> Option<(String, String)> {
    let (p, rest) = parse_paths_ref(r)?;
    removed
        .get(&p)
        .and_then(|item| resolve_json_pointer(item, &rest))?;
    Some((p, rest))
}

/// The grammar node the document walk ([`visit_refs`] from
/// [`RefNode::Doc`]) visits the value at the decoded pointer `ptr` with —
/// walking from the innermost of the `roots` (`(pointer, node)`: wrappers
/// generated by this pass, walked in place) that contains it. `None`: the
/// walk never visits it as a node (literal payload: `value`, `example(s)`,
/// `default`, `x-*` ..., or a dangling pointer).
fn walked_node_at(
    doc: &Value,
    loc: SchemaLoc,
    roots: &[(String, RefNode)],
    ptr: &str,
) -> Option<RefNode> {
    let under = |root: &str| {
        ptr.strip_prefix(root)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    let (root, node) = roots
        .iter()
        .filter(|(root, _)| under(root))
        .max_by_key(|(root, _)| root.len())
        .map_or(("", RefNode::Doc), |(root, node)| (root.as_str(), *node));
    let cur = resolve_json_pointer(doc, root)?;
    node_along(cur, loc, node, ptr.get(root.len()..)?)
}

/// The grammar node the walk visits the value at the (decoded) pointer
/// `rest` of `cur` with, when `cur` itself is walked as `node`; `None`:
/// never visited as a node (literal payload or a dangling pointer).
fn node_along(mut cur: &Value, loc: SchemaLoc, mut node: RefNode, rest: &str) -> Option<RefNode> {
    if rest.is_empty() {
        return Some(node);
    }
    for raw in rest.strip_prefix('/')?.split('/') {
        let tok = unescape_pointer(raw)?;
        cur = match cur {
            Value::Array(a) => a.get(parse_pointer_index(&tok)?)?,
            Value::Object(m) => {
                node = match child_action(loc, node, &tok) {
                    KeyAction::Child(n) | KeyAction::RefOrChild(n) => n,
                    KeyAction::Skip => return None,
                };
                m.get(&tok)?
            }
            _ => return None,
        };
    }
    Some(node)
}

/// Whether the value at the decoded pointer `ptr` — one the document walk
/// does not visit as `node` ([`walked_node_at`]), e.g. a literal
/// `#/components/examples/X/value` used as a Response — refers, read as
/// `node` and through further such targets, into a `removed` path item:
/// then it is copied (the literal itself stays byte-for-byte) instead of
/// being rewritten in place.
fn literal_reaches_removed(
    doc: &Value,
    loc: SchemaLoc,
    roots: &[(String, RefNode)],
    removed: &Map<String, Value>,
    (ptr, node): (&str, RefNode),
) -> bool {
    let mut stack = vec![(ptr.to_owned(), node)];
    let mut seen: BTreeSet<(String, RefNode)> = BTreeSet::new();
    while let Some((at, node)) = stack.pop() {
        let Some(v) = resolve_json_pointer(doc, &at) else {
            continue;
        };
        if !seen.insert((at, node)) {
            continue;
        }
        let mut hit = false;
        visit_refs(v, loc, node, &mut |r, site| {
            if into_removed(removed, r).is_some() {
                hit = true;
            } else if let Some(t) = decode_local_pointer(r) {
                if walked_node_at(doc, loc, roots, &t) != Some(site) {
                    stack.push((t, site));
                }
            }
        });
        if hit {
            return true;
        }
    }
    false
}

/// Where a copy of a literal value referenced from a `node` site is
/// re-homed: the component section of that OpenAPI type (a path item is
/// wrapped as in [`PreservedKind`]); `None` for a type without one.
fn copy_home(loc: SchemaLoc, node: RefNode) -> Option<Hoist> {
    let (section, base, path_item) = match (loc, node) {
        (SchemaLoc::V2, RefNode::Schema) => ("definitions", "crd_preserved_schema", false),
        (SchemaLoc::V3, RefNode::Schema) => ("schemas", "crd_preserved_schema", false),
        (_, RefNode::Response) => ("responses", "crd_preserved_response", false),
        (_, RefNode::Parameter) => ("parameters", "crd_preserved_parameter", false),
        (SchemaLoc::V2, RefNode::PathItem) => ("definitions", "crd_preserved_pathItem", true),
        (SchemaLoc::V3, RefNode::PathItem) => ("examples", "crd_preserved_pathItem", true),
        (SchemaLoc::V3, RefNode::RequestBody) => {
            ("requestBodies", "crd_preserved_requestBody", false)
        }
        (SchemaLoc::V3, RefNode::Header) => ("headers", "crd_preserved_header", false),
        (SchemaLoc::V3, RefNode::Example) => ("examples", "crd_preserved_example", false),
        (SchemaLoc::V3, RefNode::SecurityScheme) => {
            ("securitySchemes", "crd_preserved_securityScheme", false)
        }
        (SchemaLoc::V3, RefNode::Link) => ("links", "crd_preserved_link", false),
        (SchemaLoc::V3, RefNode::Callback) => ("callbacks", "crd_preserved_callback", false),
        _ => return None,
    };
    Some(Hoist {
        section,
        base,
        at: String::new(),
        rest: String::new(),
        path_item,
    })
}

/// Keeps every local `$ref` of `doc` that points into a path item of
/// `removed` (bundled paths dropped from `doc`: unserved ones, or those of
/// live CRDs dropped for regeneration — resolved against their original
/// values) resolvable: the referenced value is hoisted from the removed item
/// into a collision-free component (a response, parameter or v3 request
/// body of that type; otherwise the whole path item, wrapped as in
/// [`PreservedKind`]) and the `$ref` is rewritten to it.
///
/// Only real Reference Objects are scanned and rewritten: the walk follows
/// the OpenAPI grammar ([`visit_refs`] / [`visit_refs_mut`] from
/// [`RefNode::Doc`]), so a literal `"$ref"` member of a `default`,
/// `example(s)`, `value`, `enum`, `const` or `x-*` value is data and stays
/// byte-for-byte — also in a user component whose name merely resembles a
/// generated one. Every hoisted value is a work item of a BFS queue,
/// walked with its own grammar node; the path item wrappers generated by
/// THIS pass (tracked exactly, never matched by name) are walked in place.
/// A real `$ref` whose target the walk does not visit as the referencing
/// site's type (a literal such as `#/components/examples/X/value` used as
/// a Response, or a wrapper of an earlier pass) and that reaches a removed
/// path through it is pointed at a copy of the target in the component
/// section of the site's type ([`copy_home`]), which is then re-homed like
/// any hoisted value. Likewise a real `$ref` to a value INSIDE a removed
/// path that the walk does not visit as exactly the site's type (a literal
/// `.../example` or `.../default` used as a Response, or a media type's
/// `examples` map — an `ExampleMap` — used as a Schema) is pointed at a
/// typed copy of exactly that value, walked (and re-homed) as the site's
/// type — never at the hoisted holder, whose walk would leave the value's
/// `$ref`s for the site's type unwalked.
/// Chains of any depth resolve completely, and visited sets make cycles
/// safe.
fn preserve_removed_path_refs(doc: &mut Value, loc: SchemaLoc, removed: &Map<String, Value>) {
    if removed.is_empty() {
        return;
    }
    // `(path key, hoisted pointer)` -> the base `$ref` of its component.
    let mut homes: BTreeMap<(String, String), String> = BTreeMap::new();
    // `(literal target pointer, site node)` -> the `$ref` of its copy.
    let mut copies: BTreeMap<(String, RefNode), String> = BTreeMap::new();
    // `(path key, pointer into it, site node)` -> the `$ref` of the copy of
    // a removed path's literal value referenced from a `site node` site.
    let mut moved: BTreeMap<(String, String, RefNode), String> = BTreeMap::new();
    // The wrappers generated by this pass: `(pointer, grammar node)`.
    let mut roots: Vec<(String, RefNode)> = Vec::new();
    // `(pointer from the document root, grammar node)` still to re-home.
    let mut queue: VecDeque<(String, RefNode)> = VecDeque::new();
    let mut visited: HashSet<String> = HashSet::new();
    queue.push_back((String::new(), RefNode::Doc));
    while let Some((at, node)) = queue.pop_front() {
        if !visited.insert(at.clone()) {
            continue;
        }
        let mut targets: BTreeSet<(String, String)> = BTreeSet::new();
        let mut literals: BTreeSet<(String, RefNode)> = BTreeSet::new();
        let mut lifted: BTreeSet<(String, String, RefNode)> = BTreeSet::new();
        if let Some(v) = resolve_json_pointer(doc, &at) {
            visit_refs(v, loc, node, &mut |r, site| {
                if let Some((p, rest)) = into_removed(removed, r) {
                    // A target the walk never visits as the site's type —
                    // a literal `.../example` used as a Response, or a
                    // different grammar type such as a media type's
                    // `examples` map used as a Schema: a typed copy of
                    // exactly that value walked as the site's type, never
                    // its enclosing holder (walked natively, the holder
                    // would leave the target's `$ref`s for `site` unwalked).
                    let walked = removed
                        .get(&p)
                        .and_then(|item| node_along(item, loc, RefNode::PathItem, &rest));
                    if walked == Some(site) || copy_home(loc, site).is_none() {
                        targets.insert((p, rest));
                    } else if !moved.contains_key(&(p.clone(), rest.clone(), site)) {
                        lifted.insert((p, rest, site));
                    }
                    return;
                }
                let Some(t) = decode_local_pointer(r).filter(|t| !t.is_empty()) else {
                    return;
                };
                let key = (t, site);
                if !copies.contains_key(&key)
                    && walked_node_at(doc, loc, &roots, &key.0) != Some(site)
                    && literal_reaches_removed(doc, loc, &roots, removed, (&key.0, site))
                {
                    literals.insert(key);
                }
            });
        }
        for (p, rest) in targets {
            let h = hoist_for(loc, &rest);
            let key = (p, h.at.clone());
            if homes.contains_key(&key) {
                continue;
            }
            let Some(val) = removed
                .get(&key.0)
                .and_then(|item| resolve_json_pointer(item, &h.at))
            else {
                continue;
            };
            let base = insert_preserved(doc, loc, &h, val);
            if let Some(ptr) = decode_local_pointer(&base) {
                let hoisted = if h.path_item {
                    roots.push((ptr.clone(), RefNode::PathItem));
                    RefNode::PathItem
                } else {
                    section_entry_node(loc, h.section)
                };
                queue.push_back((ptr, hoisted));
            }
            homes.insert(key, base);
        }
        for (p, rest, site) in lifted {
            let (Some(h), Some(val)) = (
                copy_home(loc, site),
                removed
                    .get(&p)
                    .and_then(|item| resolve_json_pointer(item, &rest)),
            ) else {
                continue;
            };
            let base = insert_preserved(doc, loc, &h, val);
            if let Some(ptr) = decode_local_pointer(&base) {
                if h.path_item {
                    roots.push((ptr.clone(), site));
                }
                queue.push_back((ptr, site));
            }
            moved.insert((p, rest, site), base);
        }
        for (t, site) in literals {
            let Some(h) = copy_home(loc, site) else {
                continue;
            };
            let Some(val) = resolve_json_pointer(doc, &t).cloned() else {
                continue;
            };
            let base = insert_preserved(doc, loc, &h, &val);
            if let Some(ptr) = decode_local_pointer(&base) {
                if h.path_item {
                    roots.push((ptr.clone(), site));
                }
                queue.push_back((ptr, site));
            }
            copies.insert((t, site), base);
        }
        if let Some(v) = resolve_json_pointer_mut(doc, &at) {
            visit_refs_mut(v, loc, node, &mut |r, site| {
                if let Some((p, rest)) = into_removed(removed, r) {
                    if let Some(base) = moved.get(&(p.clone(), rest.clone(), site)) {
                        r.clone_from(base);
                        return;
                    }
                    let h = hoist_for(loc, &rest);
                    if let Some(base) = homes.get(&(p, h.at)) {
                        *r = append_pointer_suffix(base, &h.rest);
                    }
                } else if let Some(t) = decode_local_pointer(r) {
                    if let Some(base) = copies.get(&(t, site)) {
                        r.clone_from(base);
                    }
                }
            });
        }
    }
}

/// Inserts the hoisted `val` under a fresh name of `h.section` and returns
/// its base `$ref`.
fn insert_preserved(doc: &mut Value, loc: SchemaLoc, h: &Hoist, val: &Value) -> String {
    let Some(dst) = doc.as_object_mut() else {
        return String::new();
    };
    if loc == SchemaLoc::V3 && !dst.get("components").is_some_and(Value::is_object) {
        dst.insert("components".to_owned(), Value::Object(Map::new()));
    }
    let Some(container) = loc.container_mut(dst) else {
        return String::new();
    };
    if !container.get(h.section).is_some_and(Value::is_object) {
        container.insert(h.section.to_owned(), Value::Object(Map::new()));
    }
    let Some(Value::Object(section)) = container.get_mut(h.section) else {
        return String::new();
    };
    let mut name = h.base.to_owned();
    let mut n = 2_usize;
    while section.contains_key(&name) {
        name = format!("{}_{n}", h.base);
        n += 1;
    }
    let escaped = percent_encode_fragment(&escape_pointer(&name));
    let prefix = match loc {
        SchemaLoc::V2 => "#",
        SchemaLoc::V3 => "#/components",
    };
    let (entry, base_ref) = if h.path_item {
        let kind = match loc {
            SchemaLoc::V2 => PreservedKind::V2PathItem,
            SchemaLoc::V3 => PreservedKind::V3PathItem,
        };
        (kind.wrap_entry(val), kind.base_ref(&name))
    } else {
        (val.clone(), format!("{prefix}/{}/{escaped}", h.section))
    };
    section.insert(name, entry);
    base_ref
}

/// Whether `doc` (v2) has any path of `group/version`.
pub fn has_gv_paths(doc: &Value, group: &str, version: &str) -> bool {
    let prefix = if group.is_empty() {
        format!("/api/{version}/")
    } else {
        format!("/apis/{group}/{version}/")
    };
    doc.get("paths")
        .and_then(Value::as_object)
        .is_some_and(|p| p.keys().any(|k| k.starts_with(&prefix)))
}

/// Adds `add`'s entries to `dst` (`dst[key]`, created when absent): new
/// names always, existing ones only when `owned` claims them. Returns
/// `(written names, displaced old values)` where `displaced` captures every
/// existing entry overwritten in place.
fn merge_map(
    dst: &mut Map<String, Value>,
    key: &str,
    add: Option<&Value>,
    owned: &[String],
) -> (BTreeSet<String>, BTreeMap<String, Value>) {
    let mut written = BTreeSet::new();
    let mut displaced = BTreeMap::new();
    let Some(Value::Object(add)) = add else {
        return (written, displaced);
    };
    let entry = dst
        .entry(key.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(dst) = entry else {
        return (written, displaced);
    };
    for (k, v) in add {
        if !dst.contains_key(k) || owned.iter().any(|p| k.starts_with(p.as_str())) {
            if let Some(old) = dst.insert(k.clone(), v.clone()) {
                displaced.insert(k.clone(), old);
            }
            written.insert(k.clone());
        }
    }
    (written, displaced)
}

/// `(group, version, kind)` of one `x-kubernetes-group-version-kind` entry.
#[doc(hidden)]
#[allow(missing_docs)]
pub fn gvk_of(e: &Value) -> (String, String, String) {
    let f = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    (f("group"), f("version"), f("kind"))
}

/// Parses an RFC 6901 §4 array index (`"0"` or `[1-9][0-9]*`).
fn parse_pointer_index(s: &str) -> Option<usize> {
    if s == "0" {
        return Some(0);
    }
    let first = *s.as_bytes().first()?;
    if !matches!(first, b'1'..=b'9') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Resolves an RFC 6901 JSON Pointer `suffix` (`""` or `"/a/b~1c/0"`)
/// against `cur`.
#[doc(hidden)]
#[allow(missing_docs)]
pub fn resolve_json_pointer<'a>(mut cur: &'a Value, suffix: &str) -> Option<&'a Value> {
    if suffix.is_empty() {
        return Some(cur);
    }
    let rest = suffix.strip_prefix('/')?;
    for raw_tok in rest.split('/') {
        let tok = unescape_pointer(raw_tok)?;
        cur = match cur {
            Value::Object(m) => m.get(&tok)?,
            Value::Array(a) => a.get(parse_pointer_index(&tok)?)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// Mutable twin of [`resolve_json_pointer`].
fn resolve_json_pointer_mut<'a>(mut cur: &'a mut Value, suffix: &str) -> Option<&'a mut Value> {
    if suffix.is_empty() {
        return Some(cur);
    }
    let rest = suffix.strip_prefix('/')?;
    for raw_tok in rest.split('/') {
        let tok = unescape_pointer(raw_tok)?;
        cur = match cur {
            Value::Object(m) => m.get_mut(&tok)?,
            Value::Array(a) => a.get_mut(parse_pointer_index(&tok)?)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// Visits every real OpenAPI `(ref, caller_node)` in every section of `dst`
/// outside the schema map, skipping `skip_paths` under `paths` when given.
fn visit_external_refs<'a, F: FnMut(&'a str, RefNode)>(
    dst: &'a Map<String, Value>,
    loc: SchemaLoc,
    skip_paths: Option<&BTreeSet<String>>,
    f: &mut F,
) {
    for (k, v) in dst {
        match (loc, k.as_str()) {
            (SchemaLoc::V2, "parameters") => visit_refs(v, loc, RefNode::ParameterMap, f),
            (SchemaLoc::V2, "responses") => visit_refs(v, loc, RefNode::ResponseMap, f),
            (SchemaLoc::V3, "components") => {
                if let Value::Object(c) = v {
                    for (ck, cv) in c {
                        if ck != "schemas" {
                            if let Some(node) = component_map_node(ck) {
                                visit_refs(cv, loc, node, f);
                            }
                        }
                    }
                }
            }
            (_, "paths") => {
                if let Value::Object(paths) = v {
                    for (pk, pv) in paths {
                        if !pk.starts_with("x-") && skip_paths.is_none_or(|skip| !skip.contains(pk))
                        {
                            visit_refs(pv, loc, RefNode::PathItem, f);
                        }
                    }
                }
            }
            (SchemaLoc::V3, "webhooks") => visit_refs(v, loc, RefNode::Paths, f),
            // v2 `definitions` and non-ref top-level sections are skipped.
            _ => {}
        }
    }
}

/// Discovers every reachable non-native `$ref` target `(section, name,
/// suffix, caller_node)` in `doc` (such as `#/components/examples/Stored/value`
/// referenced from a Schema site), following nested `$ref`s transitively with
/// cycle protection. When `renamed` is supplied, evicted section-0 schema
/// names are resolved through `renamed`.
#[doc(hidden)]
#[allow(missing_docs)]
pub fn collect_non_native_targets(
    doc: &Value,
    loc: SchemaLoc,
    renamed: Option<&BTreeMap<String, String>>,
) -> BTreeSet<RefTarget> {
    let Value::Object(dst) = doc else {
        return BTreeSet::new();
    };
    let Some(container) = loc.container(dst) else {
        return BTreeSet::new();
    };
    let sections = loc.sections();
    let mut visited = BTreeSet::new();
    let mut queue: Vec<RefTarget> = Vec::new();
    let push = |r: &str, caller_node: RefNode, queue: &mut Vec<RefTarget>| {
        if let Some((sec_idx, name, suffix)) = resolve_pointer(sections, r) {
            if is_non_native_target(loc, sec_idx, &suffix, caller_node) {
                let live_name = if sec_idx == 0 {
                    renamed.and_then(|m| m.get(&name)).cloned().unwrap_or(name)
                } else {
                    name
                };
                queue.push((sec_idx, live_name, suffix, caller_node));
            }
        }
    };
    visit_refs(doc, loc, RefNode::Doc, &mut |r, caller_node| {
        push(r, caller_node, &mut queue);
    });
    while let Some((sec_idx, name, suffix, node)) = queue.pop() {
        if !visited.insert((sec_idx, name.clone(), suffix.clone(), node)) {
            continue;
        }
        let Some(comp) = lookup_component(container, loc, sec_idx, &name) else {
            continue;
        };
        let Some(sub) = resolve_json_pointer(comp, &suffix) else {
            continue;
        };
        visit_refs(sub, loc, node, &mut |r, caller_node| {
            push(r, caller_node, &mut queue);
        });
    }
    visited
}

/// Walks the resolved sub-value at `target` under its `caller_node` once
/// (guarded by `visited.0` when `allow_displaced`, else `visited.1`), pushing
/// every discovered local `$ref` into `worklist` tagged with `allow_displaced`.
fn walk_target_once(
    container: &Map<String, Value>,
    loc: SchemaLoc,
    target: RefTarget,
    allow_displaced: bool,
    visited: (&mut BTreeSet<RefTarget>, &mut BTreeSet<RefTarget>),
    worklist: &mut Vec<(RefTarget, bool)>,
) {
    let set = if allow_displaced {
        visited.0
    } else {
        visited.1
    };
    if !set.insert(target.clone()) {
        return;
    }
    let (sec_idx, name, suffix, caller_node) = target;
    let Some(comp) = lookup_component(container, loc, sec_idx, &name) else {
        return;
    };
    let Some(sub) = resolve_json_pointer(comp, &suffix) else {
        return;
    };
    let sections = loc.sections();
    visit_refs(sub, loc, caller_node, &mut |r, node| {
        if let Some((ti, tname, tsuffix)) = resolve_pointer(sections, r) {
            worklist.push(((ti, tname, tsuffix, node), allow_displaced));
        }
    });
}

/// Makes the `written` definitions of `dst` the **only** ones claiming
/// their GVKs: every other definition loses those
/// `x-kubernetes-group-version-kind` entries. Returns the initial eviction
/// candidates (`old name -> unique successor`): schemas left claiming no
/// GVKs whose evicted claims all moved to one successor (a stale bundled
/// kind schema such as `z.Widget` superseded by the regenerated
/// `com.example.v1.Widget`). Schemas whose claims moved to several distinct
/// successors lose the extension but are never added to `candidates`.
fn strip_stale_gvk_claims(
    dst: &mut Map<String, Value>,
    written: &BTreeSet<String>,
    loc: SchemaLoc,
) -> BTreeMap<String, String> {
    let mut candidates = BTreeMap::new();
    let Some(defs) = loc.schemas_mut(dst) else {
        return candidates;
    };
    let mut claims: BTreeMap<(String, String, String), &String> = BTreeMap::new();
    for name in written {
        let list = defs
            .get(name)
            .and_then(|d| d.get(GVK_EXT))
            .and_then(Value::as_array);
        for e in list.into_iter().flatten() {
            claims.entry(gvk_of(e)).or_insert(name);
        }
    }
    if claims.is_empty() {
        return candidates;
    }
    for (name, d) in defs.iter_mut() {
        if written.contains(name) {
            continue;
        }
        let Some(Value::Array(list)) = d.get_mut(GVK_EXT) else {
            continue;
        };
        let mut successors = BTreeSet::new();
        list.retain(|e| match claims.get(&gvk_of(e)) {
            Some(n) => {
                successors.insert((*n).clone());
                false
            }
            None => true,
        });
        if successors.is_empty() || !list.is_empty() {
            continue;
        }
        if let Value::Object(o) = d {
            o.remove(GVK_EXT);
        }
        if let (Some(s), true) = (successors.pop_first(), successors.is_empty()) {
            candidates.insert(name.clone(), s);
        }
    }
    candidates
}

/// Result of one pure read-only reachability pass over a frozen `candidates`
/// map and immutable `displaced` map.
struct MergeRound {
    /// Eviction candidates that must be retained because a reachable non-empty
    /// JSON Pointer suffix does not resolve in their successor.
    round_retained: BTreeSet<String>,
    /// Displaced schemas (`K ∈ displaced`) needed by a reachable retained
    /// broken-suffix `$ref`.
    needed_fallbacks: BTreeSet<String>,
    /// Actively referenced live targets reached from retained roots or inside
    /// retained components (both bare and non-native, including eviction
    /// successors and transitive helper schemas) whose nested broken-suffix
    /// `$ref`s must be rewritten.
    visited_live_retained: BTreeSet<RefTarget>,
    /// Actively referenced pointer-suffix targets inside `displaced` schemas
    /// whose nested broken-suffix `$ref`s must be rewritten.
    visited_displaced: BTreeSet<(String, String, RefNode)>,
}

/// Converged, order-independent plan produced by [`resolve_merge_fixed_point`].
struct MergePlan {
    /// Evicted schema name -> unique successor name.
    evicted: BTreeMap<String, String>,
    /// Displaced schemas (`K ∈ displaced`) needed by a reachable retained
    /// broken-suffix `$ref`.
    needed_fallbacks: BTreeSet<String>,
    /// Actively referenced live targets reached from retained roots or inside
    /// retained components (both bare and non-native, including eviction
    /// successors and transitive helper schemas) whose nested broken-suffix
    /// `$ref`s must be rewritten.
    visited_live_retained: BTreeSet<RefTarget>,
    /// Actively referenced pointer-suffix targets inside `displaced` schemas
    /// whose nested broken-suffix `$ref`s must be rewritten.
    visited_displaced: BTreeSet<(String, String, RefNode)>,
}

/// Runs one complete read-only reachability round over `dst` against the
/// **frozen** `candidates` map and immutable `displaced` map.
///
/// Never mutates `candidates`, so every set in the returned [`MergeRound`] is
/// a pure, order-independent least fixed point over the frozen reference graph.
fn evaluate_merge_round(
    dst: &Map<String, Value>,
    loc: SchemaLoc,
    added_paths: &BTreeSet<String>,
    written: &BTreeSet<String>,
    candidates: &BTreeMap<String, String>,
    displaced: &BTreeMap<String, Value>,
) -> MergeRound {
    let mut out = MergeRound {
        round_retained: BTreeSet::new(),
        needed_fallbacks: BTreeSet::new(),
        visited_live_retained: BTreeSet::new(),
        visited_displaced: BTreeSet::new(),
    };
    let (Some(container), Some(defs)) = (loc.container(dst), loc.schemas(dst)) else {
        return out;
    };
    let sections = loc.sections();
    let mut worklist: Vec<(RefTarget, bool)> = Vec::new();
    let push_ref = |r: &str,
                    caller_node: RefNode,
                    allow_displaced: bool,
                    worklist: &mut Vec<(RefTarget, bool)>| {
        if let Some((sec_idx, name, suffix)) = resolve_pointer(sections, r) {
            worklist.push(((sec_idx, name, suffix, caller_node), allow_displaced));
        }
    };
    // 1. Retained external sections (skipping newly added paths): `allow_displaced = true`.
    visit_external_refs(dst, loc, Some(added_paths), &mut |r, caller_node| {
        push_ref(r, caller_node, true, &mut worklist);
    });
    // 2. Newly added paths: `allow_displaced = false` (still protect eviction candidates).
    if !added_paths.is_empty() {
        if let Some(Value::Object(paths)) = dst.get("paths") {
            for pk in added_paths {
                if !pk.starts_with("x-") {
                    if let Some(pv) = paths.get(pk) {
                        visit_refs(pv, loc, RefNode::PathItem, &mut |r, caller_node| {
                            push_ref(r, caller_node, false, &mut worklist);
                        });
                    }
                }
            }
        }
    }
    // 3. Live non-candidate schemas: retained schemas get `allow_displaced = true`,
    //    newly `written` schemas get `allow_displaced = false`.
    for (name, val) in defs {
        if candidates.contains_key(name) {
            continue;
        }
        let allow_displaced = !written.contains(name);
        visit_refs(val, loc, RefNode::Schema, &mut |r, caller_node| {
            push_ref(r, caller_node, allow_displaced, &mut worklist);
        });
    }

    let mut visited_live_new: BTreeSet<RefTarget> = BTreeSet::new();
    while let Some(((sec_idx, target, suffix, caller_node), allow_displaced)) = worklist.pop() {
        if sec_idx == 0 {
            if let Some(succ_name) = candidates.get(&target) {
                let missing_in_succ = !suffix.is_empty()
                    && defs
                        .get(succ_name)
                        .and_then(|s| resolve_json_pointer(s, &suffix))
                        .is_none();
                if missing_in_succ {
                    out.round_retained.insert(target);
                } else {
                    let next_allow = allow_displaced || !written.contains(succ_name);
                    if next_allow || is_non_native_target(loc, 0, &suffix, caller_node) {
                        walk_target_once(
                            container,
                            loc,
                            (0, succ_name.clone(), suffix, caller_node),
                            next_allow,
                            (&mut out.visited_live_retained, &mut visited_live_new),
                            &mut worklist,
                        );
                    }
                }
                continue;
            }
            if allow_displaced && !suffix.is_empty() {
                if let Some(old_schema) = displaced.get(&target) {
                    let broken_in_new = defs
                        .get(&target)
                        .and_then(|s| resolve_json_pointer(s, &suffix))
                        .is_none();
                    let valid_in_old = resolve_json_pointer(old_schema, &suffix).is_some();
                    if broken_in_new && valid_in_old {
                        if out.needed_fallbacks.insert(target.clone()) {
                            visit_refs(old_schema, loc, RefNode::Schema, &mut |r, node| {
                                push_ref(r, node, true, &mut worklist);
                            });
                        }
                        if out
                            .visited_displaced
                            .insert((target, suffix.clone(), caller_node))
                        {
                            if let Some(sub) = resolve_json_pointer(old_schema, &suffix) {
                                visit_refs(sub, loc, caller_node, &mut |r, node| {
                                    push_ref(r, node, true, &mut worklist);
                                });
                            }
                        }
                        continue;
                    }
                }
            }
        }
        let next_allow = allow_displaced || sec_idx != 0 || !written.contains(&target);
        if next_allow || is_non_native_target(loc, sec_idx, &suffix, caller_node) {
            walk_target_once(
                container,
                loc,
                (sec_idx, target, suffix, caller_node),
                next_allow,
                (&mut out.visited_live_retained, &mut visited_live_new),
                &mut worklist,
            );
        }
    }
    out
}

/// Solves the unified simultaneous monotone fixed point for both stale schema
/// eviction (`candidates`) and displaced fallback preservation (`displaced`).
///
/// Each outer iteration evaluates [`evaluate_merge_round`] against the frozen
/// `candidates` map and shrinks `candidates` only after the full round
/// completes. Terminates in at most `candidates.len() + 1` rounds with a
/// strictly order-independent [`MergePlan`].
fn resolve_merge_fixed_point(
    dst: &Map<String, Value>,
    loc: SchemaLoc,
    added_paths: &BTreeSet<String>,
    written: &BTreeSet<String>,
    mut candidates: BTreeMap<String, String>,
    displaced: &BTreeMap<String, Value>,
) -> MergePlan {
    loop {
        let round = evaluate_merge_round(dst, loc, added_paths, written, &candidates, displaced);
        if round.round_retained.is_empty() {
            return MergePlan {
                evicted: candidates,
                needed_fallbacks: round.needed_fallbacks,
                visited_live_retained: round.visited_live_retained,
                visited_displaced: round.visited_displaced,
            };
        }
        for retained in round.round_retained {
            candidates.remove(&retained);
        }
    }
}

/// Repoints every real OpenAPI `$ref` to a `renamed` schema component at its
/// successor (including `$ref`s inside actively referenced pointer-suffix
/// targets, while leaving unreferenced literal payloads untouched), keeping
/// any JSON pointer suffix (`#/definitions/z.Widget/properties/spec` →
/// `#/definitions/com.example.v1.Widget/properties/spec`).
#[doc(hidden)]
#[allow(missing_docs)]
pub fn rewrite_refs(v: &mut Value, loc: SchemaLoc, renamed: &BTreeMap<String, String>) {
    let prefix = loc.prefix();
    let rewrite_one = |r: &mut String| {
        let Some((_, name, suffix)) = resolve_pointer(&[(prefix, "")], r) else {
            return;
        };
        if let Some(s) = renamed.get(&name) {
            *r = format!(
                "{prefix}{}{}",
                percent_encode_fragment(&escape_pointer(s)),
                percent_encode_fragment(&suffix)
            );
        }
    };
    let targets = collect_non_native_targets(v, loc, Some(renamed));
    visit_refs_mut(v, loc, RefNode::Doc, &mut |r, _| rewrite_one(r));
    if let Value::Object(dst) = v {
        if let Some(container) = loc.container_mut(dst) {
            for (sec_idx, name, suffix, node) in targets {
                if let Some(comp) = lookup_component_mut(container, loc, sec_idx, &name) {
                    if let Some(sub) = resolve_json_pointer_mut(comp, &suffix) {
                        visit_refs_mut(sub, loc, node, &mut |r, _| rewrite_one(r));
                    }
                }
            }
        }
    }
}

/// Allocates a deterministic, collision-free fallback schema key for `base`
/// that is absent from both `defs` and `used`.
fn alloc_fallback_name(base: &str, defs: &Map<String, Value>, used: &BTreeSet<String>) -> String {
    let mut cand = format!("{base}__legacy");
    let mut n = 2_usize;
    while defs.contains_key(&cand) || used.contains(&cand) {
        cand = format!("{base}__legacy_{n}");
        n += 1;
    }
    cand
}

/// Rewrites ONLY real OpenAPI `$ref`s under `v` (in structural context `node`)
/// targeting a displaced schema `K` with a non-empty JSON Pointer suffix that
/// resolves in `displaced[K]` and does NOT resolve in `new_schemas[K]`,
/// repointing them to `fallbacks[K]`. Bare `$ref`s and suffixes that still
/// resolve in `new_schemas[K]` stay pointing at `K`.
fn rewrite_broken_suffix_refs(
    v: &mut Value,
    loc: SchemaLoc,
    node: RefNode,
    fallbacks: &BTreeMap<String, String>,
    new_schemas: &BTreeMap<String, Value>,
    displaced: &BTreeMap<String, Value>,
) {
    let prefix = loc.prefix();
    visit_refs_mut(v, loc, node, &mut |r, _| {
        let Some((_, name, suffix)) = resolve_pointer(&[(prefix, "")], r) else {
            return;
        };
        if suffix.is_empty() {
            return;
        }
        let Some(fb) = fallbacks.get(&name) else {
            return;
        };
        let broken_in_new = new_schemas
            .get(&name)
            .and_then(|s| resolve_json_pointer(s, &suffix))
            .is_none();
        let valid_in_old = displaced
            .get(&name)
            .and_then(|s| resolve_json_pointer(s, &suffix))
            .is_some();
        if broken_in_new && valid_in_old {
            *r = format!(
                "{prefix}{}{}",
                percent_encode_fragment(&escape_pointer(fb)),
                percent_encode_fragment(&suffix)
            );
        }
    });
}

/// Rewrites broken-suffix `$ref`s in every retained section outside the
/// schema map (skipping newly added `added_paths`).
fn rewrite_external_broken_suffix_refs(
    dst: &mut Map<String, Value>,
    loc: SchemaLoc,
    added_paths: &BTreeSet<String>,
    fallbacks: &BTreeMap<String, String>,
    new_schemas: &BTreeMap<String, Value>,
    displaced: &BTreeMap<String, Value>,
) {
    for (k, v) in dst.iter_mut() {
        match (loc, k.as_str()) {
            (SchemaLoc::V2, "parameters") => rewrite_broken_suffix_refs(
                v,
                loc,
                RefNode::ParameterMap,
                fallbacks,
                new_schemas,
                displaced,
            ),
            (SchemaLoc::V2, "responses") => rewrite_broken_suffix_refs(
                v,
                loc,
                RefNode::ResponseMap,
                fallbacks,
                new_schemas,
                displaced,
            ),
            (SchemaLoc::V3, "components") => {
                if let Value::Object(c) = v {
                    for (ck, cv) in c.iter_mut() {
                        if ck != "schemas" {
                            if let Some(node) = component_map_node(ck) {
                                rewrite_broken_suffix_refs(
                                    cv,
                                    loc,
                                    node,
                                    fallbacks,
                                    new_schemas,
                                    displaced,
                                );
                            }
                        }
                    }
                }
            }
            (_, "paths") => {
                if let Value::Object(paths) = v {
                    for (pk, pv) in paths.iter_mut() {
                        if !pk.starts_with("x-") && !added_paths.contains(pk) {
                            rewrite_broken_suffix_refs(
                                pv,
                                loc,
                                RefNode::PathItem,
                                fallbacks,
                                new_schemas,
                                displaced,
                            );
                        }
                    }
                }
            }
            (SchemaLoc::V3, "webhooks") => rewrite_broken_suffix_refs(
                v,
                loc,
                RefNode::Paths,
                fallbacks,
                new_schemas,
                displaced,
            ),
            // v2 `definitions` and non-ref top-level sections are skipped.
            _ => {}
        }
    }
}

/// Materializes every fallback schema in `plan.needed_fallbacks` (allocating
/// collision-free fallback keys in sorted order so naming is strictly
/// deterministic and order-independent) and rewrites all retained
/// broken-suffix `$ref`s (in external sections, retained schemas, active live
/// non-native targets, and inside materialized fallback schemas plus their
/// active pointer-suffix targets).
fn apply_displaced_fallbacks(
    dst: &mut Map<String, Value>,
    loc: SchemaLoc,
    added_paths: &BTreeSet<String>,
    written: &BTreeSet<String>,
    displaced: &BTreeMap<String, Value>,
    plan: &MergePlan,
) {
    if plan.needed_fallbacks.is_empty() {
        return;
    }
    let (fallbacks, new_schemas) = {
        let Some(defs) = loc.schemas(dst) else {
            return;
        };
        let mut fallbacks = BTreeMap::new();
        let mut used_names = BTreeSet::new();
        for orig in &plan.needed_fallbacks {
            let fb = alloc_fallback_name(orig, defs, &used_names);
            used_names.insert(fb.clone());
            fallbacks.insert(orig.clone(), fb);
        }
        let new_schemas = fallbacks
            .keys()
            .filter_map(|k| defs.get(k).map(|v| (k.clone(), v.clone())))
            .collect::<BTreeMap<String, Value>>();
        (fallbacks, new_schemas)
    };
    rewrite_external_broken_suffix_refs(dst, loc, added_paths, &fallbacks, &new_schemas, displaced);
    if let Some(container) = loc.container_mut(dst) {
        for (sec_idx, name, suffix, node) in &plan.visited_live_retained {
            if let Some(comp) = lookup_component_mut(container, loc, *sec_idx, name) {
                if let Some(sub) = resolve_json_pointer_mut(comp, suffix) {
                    rewrite_broken_suffix_refs(
                        sub,
                        loc,
                        *node,
                        &fallbacks,
                        &new_schemas,
                        displaced,
                    );
                }
            }
        }
    }
    if let Some(defs) = loc.schemas_mut(dst) {
        for (name, val) in defs.iter_mut() {
            if !written.contains(name) && !plan.evicted.contains_key(name) {
                rewrite_broken_suffix_refs(
                    val,
                    loc,
                    RefNode::Schema,
                    &fallbacks,
                    &new_schemas,
                    displaced,
                );
            }
        }
        for (orig, fb) in &fallbacks {
            if let Some(mut old_schema) = displaced.get(orig).cloned() {
                rewrite_broken_suffix_refs(
                    &mut old_schema,
                    loc,
                    RefNode::Schema,
                    &fallbacks,
                    &new_schemas,
                    displaced,
                );
                for (d_orig, suffix, node) in &plan.visited_displaced {
                    if d_orig == orig {
                        if let Some(sub) = resolve_json_pointer_mut(&mut old_schema, suffix) {
                            rewrite_broken_suffix_refs(
                                sub,
                                loc,
                                *node,
                                &fallbacks,
                                &new_schemas,
                                displaced,
                            );
                        }
                    }
                }
                defs.insert(fb.clone(), old_schema);
            }
        }
    }
}

/// Finishes merging `written` / `displaced` schemas into `doc`: strips stale
/// GVK claims, solves the unified simultaneous fixed point for both stale
/// schema eviction and displaced fallback preservation, materializes any
/// needed displaced fallbacks, drops evicted schemas, and repoints `$ref`s to
/// evicted schemas.
fn finalize_schema_merge(
    doc: &mut Value,
    loc: SchemaLoc,
    added_paths: &BTreeSet<String>,
    written: &BTreeSet<String>,
    mut displaced: BTreeMap<String, Value>,
) {
    let Value::Object(dst) = doc else {
        return;
    };
    for old in displaced.values_mut() {
        if let Value::Object(o) = old {
            o.remove(GVK_EXT);
        }
    }
    let candidates = strip_stale_gvk_claims(dst, written, loc);
    if candidates.is_empty() && displaced.is_empty() {
        return;
    }
    let plan = resolve_merge_fixed_point(dst, loc, added_paths, written, candidates, &displaced);
    apply_displaced_fallbacks(dst, loc, added_paths, written, &displaced, &plan);
    if !plan.evicted.is_empty() {
        if let Some(defs) = loc.schemas_mut(dst) {
            for old in plan.evicted.keys() {
                defs.remove(old);
            }
        }
        rewrite_refs(doc, loc, &plan.evicted);
    }
}

/// Merges generated `extra` into bundled `doc` (v2): paths / definitions
/// the bundle lacks are added; definitions under an `owned` prefix (kinds
/// of group-versions installed after the bundle was loaded) replace the
/// bundled ones. Same-name replacements preserve a fallback copy (without
/// GVK claims) when a retained nested `$ref` suffix no longer resolves in
/// the replacement. A merged definition becomes the only one claiming its
/// GVKs ([`finalize_schema_merge`]); `$ref`s to an evicted one follow it.
pub fn merge_v2(doc: &mut Value, extra: &Value, owned: &[String]) {
    let Value::Object(dst) = doc else {
        return;
    };
    let (added_paths, _) = merge_map(dst, "paths", extra.get("paths"), &[]);
    let (written, displaced) = merge_map(dst, "definitions", extra.get("definitions"), owned);
    finalize_schema_merge(doc, SchemaLoc::V2, &added_paths, &written, displaced);
}

/// Merges generated `extra` into bundled `doc` (v3): paths and
/// `components.schemas` the bundle lacks are added; schemas under an
/// `owned` prefix replace the bundled ones with the same displaced-suffix
/// preservation and stale-GVK eviction guarantees as [`merge_v2`].
pub fn merge_v3(doc: &mut Value, extra: &Value, owned: &[String]) {
    let Value::Object(dst) = doc else {
        return;
    };
    let (added_paths, _) = merge_map(dst, "paths", extra.get("paths"), &[]);
    let (written, displaced) = {
        let comps = dst
            .entry("components".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(c) = comps {
            merge_map(
                c,
                "schemas",
                extra.get("components").and_then(|c| c.get("schemas")),
                owned,
            )
        } else {
            (BTreeSet::new(), BTreeMap::new())
        }
    };
    finalize_schema_merge(doc, SchemaLoc::V3, &added_paths, &written, displaced);
}

/// Internal helpers exposed exclusively to `rk-apiserver`'s unit test suite
/// via the dev-only `test-support` feature.
#[cfg(feature = "test-support")]
#[doc(hidden)]
#[allow(missing_docs, unreachable_pub)]
pub mod test_support {
    pub use super::{
        GVK_EXT, RefNode, SchemaLoc, V2_SECTIONS, V3_SECTIONS, collect_non_native_targets,
        collect_refs, decode_local_pointer, gvk_of, lookup_component, path_served,
        resolve_json_pointer, resolve_local_ref, resolve_pointer, resolve_ref,
        resolve_request_body, rewrite_refs, unescape_pointer,
    };
}
