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
//! Pruning keeps only what the current [`CatalogSnapshot`] serves: paths of
//! served group-versions **and** resources / subresources, then a full
//! transitive fixed point over every `$ref` (`#/definitions/`,
//! `#/parameters/`, `#/responses/` in v2; every `#/components/<section>/`
//! in v3) from those paths and from definitions carrying a served
//! `x-kubernetes-group-version-kind` (whose list is itself trimmed to served
//! entries), so no kept component ever dangles.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::Path;

use serde_json::{Map, Value};

use crate::catalog::CatalogSnapshot;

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

/// A validated external OpenAPI bundle.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenApiBundle {
    v2: Option<Value>,
    v3: BTreeMap<String, Value>,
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
        if let Some(d) = &v2 {
            validate_v2(d)?;
        }
        let mut out = BTreeMap::new();
        for (k, d) in v3 {
            validate_v3(&k, &d)?;
            out.insert(k, d);
        }
        Ok(Self { v2, v3: out })
    }

    /// The Swagger 2.0 document, if bundled.
    #[must_use]
    pub const fn v2(&self) -> Option<&Value> {
        self.v2.as_ref()
    }

    /// The OpenAPI v3 document `key` (`apis/apps/v1`), if bundled.
    #[must_use]
    pub fn v3(&self, key: &str) -> Option<&Value> {
        self.v3.get(key)
    }

    /// Bundled v3 keys.
    pub fn v3_keys(&self) -> impl Iterator<Item = &str> {
        self.v3.keys().map(String::as_str)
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
fn served_gvks(snap: &CatalogSnapshot) -> BTreeSet<(String, String, String)> {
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
fn resource_served(snap: &CatalogSnapshot, group: &str, version: &str, rest: &[&str]) -> bool {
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
    // Namespaced form: namespaces/{namespace}/<resource>[/{name}[/<sub>]].
    if let (Some(&"namespaces"), Some(_), Some(res)) = (rest.first(), rest.get(1), rest.get(2)) {
        if rest.len() <= 5 && check(res, rest.get(4).copied(), Some(true)) {
            return true;
        }
    }
    // Cluster form (or the all-namespaces list of a namespaced kind):
    // <resource>[/{name}[/<sub>]].
    match rest {
        [res] => check(res, None, None),
        [res, _name] => check(res, None, Some(false)),
        [res, _name, sub] => check(res, Some(sub), Some(false)),
        _ => false,
    }
}

/// Whether `path` (a v2 / v3 path key) is served.
fn path_served(snap: &CatalogSnapshot, path: &str) -> bool {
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
        _ => false,
    }
}

/// Collects every `$ref` string under `v`.
fn collect_refs<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k == "$ref" {
                    if let Some(r) = x.as_str() {
                        out.push(r);
                    }
                } else {
                    collect_refs(x, out);
                }
            }
        }
        Value::Array(a) => {
            for x in a {
                collect_refs(x, out);
            }
        }
        _ => {}
    }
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

const GVK_EXT: &str = "x-kubernetes-group-version-kind";

/// The `$ref`-able sections of a Swagger 2.0 document: `(pointer prefix,
/// key)`. The first is the definitions section.
const V2_SECTIONS: [(&str, &str); 3] = [
    ("#/definitions/", "definitions"),
    ("#/parameters/", "parameters"),
    ("#/responses/", "responses"),
];

/// The `$ref`-able sections of `components` in an OpenAPI 3.0 document.
/// The first is the schemas section.
const V3_SECTIONS: [(&str, &str); 8] = [
    ("#/components/schemas/", "schemas"),
    ("#/components/responses/", "responses"),
    ("#/components/parameters/", "parameters"),
    ("#/components/examples/", "examples"),
    ("#/components/requestBodies/", "requestBodies"),
    ("#/components/headers/", "headers"),
    ("#/components/links/", "links"),
    ("#/components/callbacks/", "callbacks"),
];

/// RFC 6901 unescaping of one reference token (`~1` then `~0`).
fn unescape_pointer(s: &str) -> String {
    s.replace("~1", "/").replace("~0", "~")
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
fn resolve_pointer(sections: &[(&str, &str)], r: &str) -> Option<(usize, String, String)> {
    let pointer = percent_decode(r.strip_prefix('#')?)?;
    sections.iter().enumerate().find_map(|(i, (prefix, _))| {
        let rest = pointer.strip_prefix(prefix.strip_prefix('#').unwrap_or(prefix))?;
        let (name, suffix) = rest
            .split_once('/')
            .map_or((rest, String::new()), |(n, s)| (n, format!("/{s}")));
        (!name.is_empty()).then(|| (i, unescape_pointer(name), suffix))
    })
}

/// `(section index, component name)` a local `$ref` points into (see
/// [`resolve_pointer`]).
fn resolve_ref(sections: &[(&str, &str)], r: &str) -> Option<(usize, String)> {
    resolve_pointer(sections, r).map(|(i, name, _)| (i, name))
}

/// Prunes the `$ref`-able `sections` of `container` to the components
/// transitively reachable from `roots` (and served-GVK definitions in the
/// first section): a fixed point over every `$ref` of every kept component,
/// whatever section it lives in. Returns one pruned map per section
/// (`None` for a section `container` lacks).
fn prune_sections(
    container: &Map<String, Value>,
    sections: &[(&str, &str)],
    roots: &Value,
    served: &BTreeSet<(String, String, String)>,
) -> Vec<Option<Map<String, Value>>> {
    let maps: Vec<Option<&Map<String, Value>>> = sections
        .iter()
        .map(|(_, k)| container.get(*k).and_then(Value::as_object))
        .collect();
    let mut keep: Vec<BTreeSet<String>> = vec![BTreeSet::new(); sections.len()];
    let mut queue: Vec<(usize, String)> = Vec::new();
    let mut refs = Vec::new();
    collect_refs(roots, &mut refs);
    queue.extend(refs.iter().filter_map(|r| resolve_ref(sections, r)));
    if let Some(Some(defs)) = maps.first() {
        for (name, d) in *defs {
            if d.get(GVK_EXT).and_then(|g| trim_gvks(g, served)).is_some() {
                queue.push((0, name.clone()));
            }
        }
    }
    while let Some((i, name)) = queue.pop() {
        let Some(Some(m)) = maps.get(i) else {
            continue;
        };
        let Some(d) = m.get(&name) else {
            continue;
        };
        let Some(k) = keep.get_mut(i) else {
            continue;
        };
        if !k.insert(name) {
            continue;
        }
        let mut refs = Vec::new();
        collect_refs(d, &mut refs);
        queue.extend(refs.iter().filter_map(|r| resolve_ref(sections, r)));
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
/// PATCH body the REST handler accepts ([`crate::rest::PATCH_MEDIA_TYPES`]).
fn patch_media_served(media: &str) -> bool {
    let base = media.split(';').next().unwrap_or("").trim();
    crate::rest::PATCH_MEDIA_TYPES
        .iter()
        .any(|m| m.eq_ignore_ascii_case(base))
}

/// What a bundled PATCH operation can inherit from outside its path item:
/// the v2 root `consumes` and the v3 `components.requestBodies`.
#[derive(Clone, Copy, Default)]
struct PatchScope<'a> {
    /// Swagger 2.0 document-level `consumes`.
    root_consumes: Option<&'a Vec<Value>>,
    /// OpenAPI 3.0 `components.requestBodies`.
    request_bodies: Option<&'a Map<String, Value>>,
}

/// Follows a v3 `requestBody` through `$ref`s to
/// `#/components/requestBodies/<name>` (percent-decoded, `~`-unescaped) to
/// the Request Body Object. Every acyclic chain resolves, however long
/// (each hop names a distinct component of the finite
/// `components.requestBodies` map, so a `visited` set bounds the walk
/// without truncating it); `None` when a `$ref` is external, dangling,
/// points elsewhere or into a component, or the chain revisits a
/// component (a cycle).
fn resolve_request_body<'a>(
    body: &'a Value,
    bodies: Option<&'a Map<String, Value>>,
) -> Option<&'a Value> {
    let section = V3_SECTIONS
        .iter()
        .position(|(_, k)| *k == "requestBodies")?;
    let mut visited = BTreeSet::new();
    let mut cur = body;
    loop {
        let Some(r) = cur.get("$ref").and_then(Value::as_str) else {
            return Some(cur);
        };
        let (i, name, suffix) = resolve_pointer(&V3_SECTIONS, r)?;
        if i != section || !suffix.is_empty() {
            return None;
        }
        cur = bodies?.get(&name)?;
        if !visited.insert(name) {
            return None;
        }
    }
}

/// Restricts a bundled path item's PATCH request media types — v2
/// `consumes`, v3 `requestBody.content` — to what the handler accepts, so
/// a bundle never advertises server-side apply
/// (`application/apply-patch+yaml`, `…+cbor`) before it is served. What
/// the operation would inherit is materialized on it first: the v2 root
/// `consumes` when it has none, and the v3 `requestBodies` component its
/// `requestBody.$ref` names (inlined, so a non-PATCH operation sharing the
/// component keeps every media type, and pruning drops the component once
/// nothing else references it). A `requestBody.$ref` that resolves to no
/// Request Body Object (cyclic, dangling, external, or pointing anywhere
/// but a whole `requestBodies` component) cannot be filtered, so the
/// PATCH operation loses its `requestBody` rather than publish an
/// unvetted reference that might advertise an unserved media type.
fn restrict_patch(item: &mut Value, scope: PatchScope<'_>) {
    let Some(Value::Object(op)) = item.get_mut("patch") else {
        return;
    };
    if let Some(root) = scope.root_consumes {
        if !op.contains_key("consumes") {
            op.insert("consumes".to_owned(), Value::Array(root.clone()));
        }
    }
    if let Some(Value::Array(c)) = op.get_mut("consumes") {
        c.retain(|t| t.as_str().is_some_and(patch_media_served));
    }
    let inlined = op
        .get("requestBody")
        .filter(|b| b.get("$ref").is_some())
        .map(|b| resolve_request_body(b, scope.request_bodies).cloned());
    match inlined {
        Some(Some(body)) => {
            op.insert("requestBody".to_owned(), body);
        }
        Some(None) => {
            op.remove("requestBody");
        }
        None => {}
    }
    if let Some(Value::Object(content)) =
        op.get_mut("requestBody").and_then(|b| b.get_mut("content"))
    {
        content.retain(|t, _| patch_media_served(t));
    }
}

/// Keeps served paths (and `x-` path extensions), dropping those of
/// group-versions installed after the bundle was loaded (regenerated
/// instead); PATCH media types are restricted to the served ones.
fn prune_paths(
    snap: &CatalogSnapshot,
    paths: &Map<String, Value>,
    scope: PatchScope<'_>,
) -> Map<String, Value> {
    paths
        .iter()
        .filter(|(p, _)| {
            p.starts_with("x-")
                || (path_served(snap, p)
                    && path_gv(p).is_none_or(|(g, v)| !snap.openapi_overridden(g, v)))
        })
        .map(|(p, v)| {
            let mut v = v.clone();
            if !p.starts_with("x-") {
                restrict_patch(&mut v, scope);
            }
            (p.clone(), v)
        })
        .collect()
}

/// Prunes a Swagger 2.0 document to `snap`.
pub(crate) fn prune_v2(snap: &CatalogSnapshot, doc: &Value) -> Value {
    let Value::Object(m) = doc else {
        return doc.clone();
    };
    let served = served_gvks(snap);
    let empty = Map::new();
    let scope = PatchScope {
        root_consumes: m.get("consumes").and_then(Value::as_array),
        request_bodies: None,
    };
    let paths = Value::Object(prune_paths(
        snap,
        m.get("paths").and_then(Value::as_object).unwrap_or(&empty),
        scope,
    ));
    let pruned = prune_sections(m, &V2_SECTIONS, &paths, &served);
    let mut out = m.clone();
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
pub(crate) fn prune_v3(snap: &CatalogSnapshot, doc: &Value) -> Value {
    let Value::Object(m) = doc else {
        return doc.clone();
    };
    let served = served_gvks(snap);
    let empty = Map::new();
    let comps = m
        .get("components")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let scope = PatchScope {
        root_consumes: None,
        request_bodies: comps.get("requestBodies").and_then(Value::as_object),
    };
    let paths = Value::Object(prune_paths(
        snap,
        m.get("paths").and_then(Value::as_object).unwrap_or(&empty),
        scope,
    ));
    let pruned = prune_sections(comps, &V3_SECTIONS, &paths, &served);
    let mut c = comps.clone();
    for ((_, key), section) in V3_SECTIONS.iter().zip(pruned) {
        if let Some(section) = section {
            c.insert((*key).to_owned(), Value::Object(section));
        }
    }
    if !c.contains_key("schemas") {
        c.insert("schemas".to_owned(), Value::Object(Map::new()));
    }
    let mut out = m.clone();
    out.insert("paths".to_owned(), paths);
    out.insert("components".to_owned(), Value::Object(c));
    Value::Object(out)
}

/// The resources of `group/version` in `snap` that `doc` (v2 or v3) has no
/// path for (installed before the bundle was loaded but missing from it).
pub(crate) fn missing_resources(
    snap: &CatalogSnapshot,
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

/// Whether `doc` (v2) has any path of `group/version`.
pub(crate) fn has_gv_paths(doc: &Value, group: &str, version: &str) -> bool {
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
/// names always, existing ones only when `owned` claims them. Returns the
/// names written.
fn merge_map(
    dst: &mut Map<String, Value>,
    key: &str,
    add: Option<&Value>,
    owned: &[String],
) -> BTreeSet<String> {
    let mut written = BTreeSet::new();
    let Some(Value::Object(add)) = add else {
        return written;
    };
    let entry = dst
        .entry(key.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(dst) = entry else {
        return written;
    };
    for (k, v) in add {
        if !dst.contains_key(k) || owned.iter().any(|p| k.starts_with(p.as_str())) {
            dst.insert(k.clone(), v.clone());
            written.insert(k.clone());
        }
    }
    written
}

/// `(group, version, kind)` of one `x-kubernetes-group-version-kind` entry.
fn gvk_of(e: &Value) -> (String, String, String) {
    let f = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    (f("group"), f("version"), f("kind"))
}

/// Makes the `written` definitions of `defs` the **only** ones claiming
/// their GVKs: every other definition loses those
/// `x-kubernetes-group-version-kind` entries. One left claiming nothing
/// whose evicted claims all moved to **one** successor (a stale bundled
/// kind schema such as `z.Widget` superseded by the regenerated
/// `com.example.v1.Widget`) is dropped; one whose claims moved to several
/// distinct successors (`com.example.v1.Widget` and `…v2.Widget`) has no
/// single replacement, so it stays (without the extension) for the
/// `$ref`s still naming it. Returns the replacement candidates
/// `old name -> successor` (still in `defs`, their emptied claim list in
/// place) for [`replace_evicted`].
fn evict_stale_claims(
    defs: &mut Map<String, Value>,
    written: &BTreeSet<String>,
) -> BTreeMap<String, String> {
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
    let mut dropped = BTreeMap::new();
    if claims.is_empty() {
        return dropped;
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
        match (successors.pop_first(), successors.is_empty()) {
            (Some(s), true) => {
                dropped.insert(name.clone(), s);
            }
            _ => {
                if let Value::Object(o) = d {
                    o.remove(GVK_EXT);
                }
            }
        }
    }
    dropped
}

/// Collects every `$ref` string under `v` except those inside `skip`
/// (compared by address).
fn collect_refs_except<'a>(v: &'a Value, skip: &Map<String, Value>, out: &mut Vec<&'a str>) {
    match v {
        Value::Object(m) if core::ptr::eq(m, skip) => {}
        Value::Object(m) => {
            for (k, x) in m {
                if k == "$ref" {
                    if let Some(r) = x.as_str() {
                        out.push(r);
                    }
                } else {
                    collect_refs_except(x, skip, out);
                }
            }
        }
        Value::Array(a) => {
            for x in a {
                collect_refs_except(x, skip, out);
            }
        }
        _ => {}
    }
}

/// The replacement candidates (`old -> successor`) a retained `$ref` still
/// needs: one pointing **into** `old` (`#/definitions/z.Widget/properties/legacy`)
/// whose JSON pointer suffix (RFC 6901: `~1` / `~0` unescaped, array
/// indices) does not resolve in the successor would dangle once rewritten.
/// Retained `$ref`s are those outside the `defs` section (paths,
/// parameters, responses, request bodies, …) plus those of every
/// definition that stays — non-candidates and, to a fixed point, the
/// candidates kept here.
fn stranded(
    doc: &Value,
    defs: &Map<String, Value>,
    prefix: &str,
    dropped: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut outside = Vec::new();
    collect_refs_except(doc, defs, &mut outside);
    let mut keep = BTreeSet::new();
    loop {
        let mut refs = outside.clone();
        for (name, d) in defs {
            if !dropped.contains_key(name) || keep.contains(name) {
                collect_refs(d, &mut refs);
            }
        }
        let before = keep.len();
        for r in refs {
            let Some((_, name, suffix)) = resolve_pointer(&[(prefix, "")], r) else {
                continue;
            };
            if suffix.is_empty() || keep.contains(&name) {
                continue;
            }
            let Some(succ) = dropped.get(&name) else {
                continue;
            };
            if defs.get(succ).and_then(|d| d.pointer(&suffix)).is_none() {
                keep.insert(name);
            }
        }
        if keep.len() == before {
            return keep;
        }
    }
}

/// Completes [`evict_stale_claims`] on `doc`'s definitions at JSON pointer
/// `defs_at` (`$ref` prefix `prefix`): a candidate some retained `$ref`
/// still needs ([`stranded`]) is kept — without its stale
/// `x-kubernetes-group-version-kind`, its `$ref`s untouched — and every
/// other candidate is dropped with its `$ref`s repointed at the successor
/// ([`rewrite_refs`]).
fn replace_evicted(
    doc: &mut Value,
    prefix: &str,
    defs_at: &str,
    mut dropped: BTreeMap<String, String>,
) {
    if dropped.is_empty() {
        return;
    }
    let keep = match doc.pointer(defs_at).and_then(Value::as_object) {
        Some(defs) => stranded(doc, defs, prefix, &dropped),
        None => return,
    };
    let Some(Value::Object(defs)) = doc.pointer_mut(defs_at) else {
        return;
    };
    for name in &keep {
        dropped.remove(name);
        if let Some(Value::Object(o)) = defs.get_mut(name) {
            o.remove(GVK_EXT);
        }
    }
    for old in dropped.keys() {
        defs.remove(old);
    }
    if !dropped.is_empty() {
        rewrite_refs(doc, prefix, &dropped);
    }
}

/// Repoints every `$ref` to a `renamed` component (`prefix` + name) at its
/// successor, keeping any JSON pointer suffix
/// (`#/definitions/z.Widget/properties/spec` →
/// `#/definitions/com.example.v1.Widget/properties/spec`).
fn rewrite_refs(v: &mut Value, prefix: &str, renamed: &BTreeMap<String, String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                if k != "$ref" {
                    rewrite_refs(x, prefix, renamed);
                    continue;
                }
                let succ = x
                    .as_str()
                    .and_then(|r| resolve_pointer(&[(prefix, "")], r))
                    .and_then(|(_, name, suffix)| Some((renamed.get(&name)?, suffix)));
                if let Some((s, suffix)) = succ {
                    *x = Value::String(format!(
                        "{prefix}{}{}",
                        percent_encode_fragment(&escape_pointer(s)),
                        percent_encode_fragment(&suffix)
                    ));
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| rewrite_refs(x, prefix, renamed)),
        _ => {}
    }
}

/// Merges generated `extra` into bundled `doc` (v2): paths / definitions
/// the bundle lacks are added; definitions under an `owned` prefix (kinds
/// of group-versions installed after the bundle was loaded) replace the
/// bundled ones. A merged definition becomes the only one claiming its
/// GVKs ([`evict_stale_claims`]); `$ref`s to an evicted one follow it
/// unless one still needs it ([`replace_evicted`]).
pub(crate) fn merge_v2(doc: &mut Value, extra: &Value, owned: &[String]) {
    let Value::Object(dst) = doc else {
        return;
    };
    merge_map(dst, "paths", extra.get("paths"), &[]);
    let written = merge_map(dst, "definitions", extra.get("definitions"), owned);
    let renamed = match dst.get_mut("definitions") {
        Some(Value::Object(defs)) => evict_stale_claims(defs, &written),
        _ => BTreeMap::new(),
    };
    replace_evicted(doc, V2_SECTIONS[0].0, "/definitions", renamed);
}

/// Merges generated `extra` into bundled `doc` (v3): paths and
/// `components.schemas` the bundle lacks are added (each merged schema the
/// only one claiming its GVKs, like [`merge_v2`]).
pub(crate) fn merge_v3(doc: &mut Value, extra: &Value) {
    let Value::Object(dst) = doc else {
        return;
    };
    merge_map(dst, "paths", extra.get("paths"), &[]);
    let comps = dst
        .entry("components".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let mut renamed = BTreeMap::new();
    if let Value::Object(c) = comps {
        let written = merge_map(
            c,
            "schemas",
            extra.get("components").and_then(|c| c.get("schemas")),
            &[],
        );
        if let Some(Value::Object(schemas)) = c.get_mut("schemas") {
            renamed = evict_stale_claims(schemas, &written);
        }
    }
    replace_evicted(doc, V3_SECTIONS[0].0, "/components/schemas", renamed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::ApiCatalog;
    use serde_json::json;

    fn gz(data: &[u8]) -> Vec<u8> {
        crate::httpcache::gzip(data)
    }

    fn sample_v2() -> Value {
        json!({
            "swagger": "2.0",
            "info": { "title": "Kubernetes", "version": "v1.37.3" },
            "paths": {
                "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": { "200": { "description": "OK", "schema": { "$ref": "#/definitions/io.k8s.api.core.v1.PodList" } } }, "parameters": [{ "$ref": "#/parameters/limit-1NfNmdNH" }] } },
                "/api/v1/namespaces/{namespace}/pods/{name}/log": { "get": { "responses": {} } },
                "/api/v1/componentstatuses": { "get": { "responses": {} } },
                "/apis/batch/v1/jobs": { "get": { "responses": { "200": { "description": "OK", "schema": { "$ref": "#/definitions/io.k8s.api.batch.v1.JobList" } } } } },
                "/apis/apps/v1/namespaces/{namespace}/deployments/{name}/scale": { "get": { "responses": {} } },
                "/logs/": { "get": { "responses": {} } }
            },
            "parameters": {
                "limit-1NfNmdNH": { "in": "query", "name": "limit", "type": "integer", "uniqueItems": true },
                "unused-x": { "in": "query", "name": "x", "type": "string" }
            },
            "definitions": {
                "io.k8s.api.core.v1.PodList": { "type": "object", "properties": { "items": { "type": "array", "items": { "$ref": "#/definitions/io.k8s.api.core.v1.Pod" } } } },
                "io.k8s.api.core.v1.Pod": { "type": "object", "x-kubernetes-group-version-kind": [{ "group": "", "kind": "Pod", "version": "v1" }] },
                "io.k8s.api.batch.v1.JobList": { "type": "object" },
                "io.k8s.api.batch.v1.Job": { "type": "object", "x-kubernetes-group-version-kind": [{ "group": "batch", "kind": "Job", "version": "v1" }] },
                "io.k8s.apimachinery.pkg.apis.meta.v1.DeleteOptions": { "type": "object", "x-kubernetes-group-version-kind": [
                    { "group": "", "kind": "DeleteOptions", "version": "v1" },
                    { "group": "batch", "kind": "DeleteOptions", "version": "v1" }
                ] }
            }
        })
    }

    #[test]
    fn load_and_validate() {
        let doc = sample_v2();
        let b = OpenApiBundle::from_gzip(&gz(&serde_json::to_vec(&doc).unwrap())).unwrap();
        assert_eq!(b.v2(), Some(&doc));
        let wrapped = json!({
            "openapi_v3": { "apis/apps/v1": { "openapi": "3.0.0", "info": {}, "paths": {}, "components": { "schemas": {} } } }
        });
        let b = OpenApiBundle::from_json(&serde_json::to_vec(&wrapped).unwrap()).unwrap();
        assert!(b.v2().is_none() && b.v3("apis/apps/v1").is_some());
        for bad_doc in [
            json!([]),
            json!({ "swagger": "3.0", "info": {}, "paths": {}, "definitions": {} }),
            json!({ "swagger": "2.0", "info": {}, "paths": [], "definitions": {} }),
            json!({ "openapi_v3": { "/abs": { "openapi": "3.0.0", "info": {}, "paths": {} } } }),
            json!({ "openapi_v3": { "api/v1": { "openapi": "2.0", "info": {}, "paths": {} } } }),
            // OpenAPI 3.1 (type arrays) is not the gnostic 3.0 wire schema.
            json!({ "openapi_v3": { "api/v1": { "openapi": "3.1.0", "info": {}, "paths": {} } } }),
            json!({ "openapi_v3": { "api/v1": { "openapi": "3.10", "info": {}, "paths": {} } } }),
            json!({ "nothing": true }),
        ] {
            assert!(OpenApiBundle::from_json(&serde_json::to_vec(&bad_doc).unwrap()).is_err());
        }
    }

    #[test]
    fn bounded_and_fail_closed() {
        // A gzip bomb: 8 MiB of zeros compresses to a few KiB.
        let bomb = gz(&vec![b' '; 8 * 1024 * 1024]);
        assert!(bomb.len() < 64 * 1024);
        let e = OpenApiBundle::from_gzip_with_limit(&bomb, 1024 * 1024).unwrap_err();
        assert!(e.message().contains("exceeds"), "{e}");
        // Corrupt: flip a byte in the deflate stream / CRC trailer.
        let mut good = gz(&serde_json::to_vec(&sample_v2()).unwrap());
        let n = good.len();
        good[n - 6] ^= 0xff;
        assert!(OpenApiBundle::from_gzip(&good).is_err());
        assert!(OpenApiBundle::from_gzip(b"{\"swagger\":\"2.0\"}").is_err());
        let truncated = gz(&serde_json::to_vec(&sample_v2()).unwrap());
        assert!(OpenApiBundle::from_gzip(&truncated[..truncated.len() / 2]).is_err());
    }

    #[test]
    fn prune_to_served() {
        let snap = ApiCatalog::builtin().snapshot();
        let p = prune_v2(&snap, &sample_v2());
        let paths = p["paths"].as_object().unwrap();
        assert!(paths.contains_key("/api/v1/namespaces/{namespace}/pods"));
        assert!(
            paths.contains_key("/apis/apps/v1/namespaces/{namespace}/deployments/{name}/scale")
        );
        for gone in [
            "/api/v1/namespaces/{namespace}/pods/{name}/log",
            "/api/v1/componentstatuses",
            "/apis/batch/v1/jobs",
            "/logs/",
        ] {
            assert!(!paths.contains_key(gone), "{gone}");
        }
        let defs = p["definitions"].as_object().unwrap();
        assert!(defs.contains_key("io.k8s.api.core.v1.Pod"));
        assert!(defs.contains_key("io.k8s.api.core.v1.PodList"));
        assert!(!defs.contains_key("io.k8s.api.batch.v1.Job"));
        assert!(!defs.contains_key("io.k8s.api.batch.v1.JobList"));
        assert_eq!(
            defs["io.k8s.apimachinery.pkg.apis.meta.v1.DeleteOptions"][GVK_EXT],
            json!([{ "group": "", "kind": "DeleteOptions", "version": "v1" }])
        );
        let params = p["parameters"].as_object().unwrap();
        assert!(params.contains_key("limit-1NfNmdNH") && !params.contains_key("unused-x"));
    }

    #[test]
    fn pruning_follows_refs_across_every_component_section() {
        let snap = ApiCatalog::builtin().snapshot();
        let v3 = json!({
            "openapi": "3.0.0", "info": {},
            "paths": { "/api/v1/namespaces/{namespace}/pods": { "get": {
                "parameters": [{ "$ref": "#/components/parameters/limit" }],
                "requestBody": { "$ref": "#/components/requestBodies/Body" },
                "responses": { "200": { "$ref": "#/components/responses/PodOK" } }
            } } },
            "components": {
                "responses": {
                    "PodOK": {
                        "description": "OK",
                        "headers": { "X": { "$ref": "#/components/headers/H" } },
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/io.k8s.api.core.v1.PodList" } } }
                    },
                    "Unused": { "description": "x", "content": { "a/b": { "schema": { "$ref": "#/components/schemas/Orphan" } } } }
                },
                "parameters": { "limit": { "name": "limit", "in": "query", "schema": { "$ref": "#/components/schemas/Limit" } } },
                "requestBodies": { "Body": { "content": { "a/b": { "schema": { "$ref": "#/components/schemas/Body~1Type" } } } } },
                "headers": { "H": { "schema": { "$ref": "#/components/schemas/HType" } } },
                "schemas": {
                    "io.k8s.api.core.v1.PodList": { "type": "object" },
                    "Limit": { "type": "integer" },
                    "Body/Type": { "type": "object" },
                    "HType": { "type": "string" },
                    "Orphan": { "type": "string" }
                },
                "securitySchemes": { "BearerToken": { "type": "apiKey", "name": "authorization", "in": "header" } }
            }
        });
        let p = prune_v3(&snap, &v3);
        let c = &p["components"];
        assert!(c["responses"].get("PodOK").is_some());
        assert!(c["responses"].get("Unused").is_none());
        assert!(c["parameters"].get("limit").is_some());
        assert!(c["requestBodies"].get("Body").is_some());
        assert!(c["headers"].get("H").is_some());
        for kept in ["io.k8s.api.core.v1.PodList", "Limit", "Body/Type", "HType"] {
            assert!(c["schemas"].get(kept).is_some(), "{kept}");
        }
        assert!(c["schemas"].get("Orphan").is_none());
        assert!(c["securitySchemes"].get("BearerToken").is_some());

        let mut v2 = sample_v2();
        v2["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"]["404"] =
            json!({ "$ref": "#/responses/NotFound" });
        v2["responses"] = json!({
            "NotFound": { "description": "nf", "schema": { "$ref": "#/definitions/NotFoundStatus" } },
            "Unused": { "description": "u" }
        });
        v2["definitions"]["NotFoundStatus"] = json!({ "type": "object" });
        let p = prune_v2(&snap, &v2);
        assert!(p["responses"].get("NotFound").is_some());
        assert!(p["responses"].get("Unused").is_none());
        assert!(p["definitions"].get("NotFoundStatus").is_some());
    }

    #[test]
    fn path_classification() {
        let snap = ApiCatalog::builtin().snapshot();
        for (p, want) in [
            ("/api/", true),
            ("/api/v1/", true),
            ("/api/v1/namespaces", true),
            ("/api/v1/namespaces/{name}", true),
            ("/api/v1/namespaces/{name}/finalize", true),
            ("/api/v1/namespaces/{name}/status", true),
            ("/api/v1/nodes/{name}/proxy", false),
            ("/api/v1/watch/namespaces/{namespace}/pods/{name}", true),
            ("/api/v1/pods", true),
            ("/api/v1/namespaces/{namespace}/pods/{name}/binding", true),
            ("/api/v1/namespaces/{namespace}/pods/{name}/exec", false),
            ("/apis/apps/", true),
            ("/apis/batch/", false),
            ("/apis/apps/v1beta1/", false),
            ("/version/", true),
            ("/.well-known/openid-configuration/", false),
        ] {
            assert_eq!(path_served(&snap, p), want, "{p}");
        }
    }

    /// Bundled PATCH operations advertise exactly the handler's PATCH media
    /// types (no server-side apply until it is served).
    #[test]
    fn bundled_patch_media_types_match_handler() {
        let snap = ApiCatalog::builtin().snapshot();
        let all = json!([
            "application/json-patch+json",
            "application/merge-patch+json",
            "application/strategic-merge-patch+json",
            "application/apply-patch+yaml",
            "application/apply-patch+cbor"
        ]);
        let mut v2 = sample_v2();
        v2["paths"]["/api/v1/namespaces/{name}"] = json!({
            "patch": { "consumes": all, "responses": {} },
            "get": { "consumes": ["*/*"], "responses": {} }
        });
        let p = prune_v2(&snap, &v2);
        let op = &p["paths"]["/api/v1/namespaces/{name}"];
        assert_eq!(
            op["patch"]["consumes"],
            json!(crate::rest::PATCH_MEDIA_TYPES)
        );
        assert_eq!(op["get"]["consumes"], json!(["*/*"]));
        let body = json!({ "schema": { "type": "object" } });
        let content: Map<String, Value> = all
            .as_array()
            .unwrap()
            .iter()
            .map(|t| (t.as_str().unwrap().to_owned(), body.clone()))
            .collect();
        let v3 = json!({
            "openapi": "3.0.0", "info": {},
            "paths": { "/api/v1/namespaces/{name}": { "patch": {
                "requestBody": { "content": content, "required": true },
                "responses": {}
            } } }
        });
        let p = prune_v3(&snap, &v3);
        let got: Vec<&String> =
            p["paths"]["/api/v1/namespaces/{name}"]["patch"]["requestBody"]["content"]
                .as_object()
                .unwrap()
                .keys()
                .collect();
        let mut want = crate::rest::PATCH_MEDIA_TYPES.to_vec();
        want.sort_unstable();
        assert_eq!(got, want);
        super::super::gnostic_v3::encode_document(&p).unwrap();
    }

    /// A regenerated definition is the only one claiming its GVK; the
    /// stale bundled one is evicted and `$ref`s follow the successor.
    #[test]
    fn merged_definitions_evict_stale_gvk_claims() {
        let gvk = |k: &str| json!([{ "group": "example.com", "kind": k, "version": "v1" }]);
        let mut doc = json!({
            "swagger": "2.0", "info": {},
            "paths": { "/x": { "get": { "responses": { "200": {
                "description": "OK", "schema": { "$ref": "#/definitions/z.Widget" }
            } } } } },
            "definitions": {
                "z.Widget": { "type": "object", GVK_EXT: gvk("Widget") },
                "z.WidgetList": { "type": "object", "properties": {
                    "items": { "type": "array", "items": { "$ref": "#/definitions/z.Widget" } }
                }, GVK_EXT: gvk("WidgetList") },
                "z.Shared": { "type": "object", GVK_EXT: [
                    { "group": "example.com", "kind": "Widget", "version": "v1" },
                    { "group": "other.io", "kind": "Gadget", "version": "v1" }
                ] },
                "z.Unrelated": { "type": "object", GVK_EXT: gvk("Gizmo") }
            }
        });
        let extra = json!({
            "paths": {},
            "definitions": {
                "com.example.v1.Widget": { "type": "object", GVK_EXT: gvk("Widget") },
                "com.example.v1.WidgetList": { "type": "object", "properties": {
                    "items": { "type": "array", "items": { "$ref": "#/definitions/com.example.v1.Widget" } }
                }, GVK_EXT: gvk("WidgetList") }
            }
        });
        merge_v2(&mut doc, &extra, &["com.example.v1.".to_owned()]);
        let defs = doc["definitions"].as_object().unwrap();
        let claimants: Vec<&String> = defs
            .iter()
            .filter(|(_, d)| {
                d[GVK_EXT].as_array().is_some_and(|l| {
                    l.iter()
                        .any(|e| gvk_of(e) == ("example.com".into(), "v1".into(), "Widget".into()))
                })
            })
            .map(|(n, _)| n)
            .collect();
        assert_eq!(claimants, ["com.example.v1.Widget"]);
        assert!(!defs.contains_key("z.Widget") && !defs.contains_key("z.WidgetList"));
        // A definition still claiming other GVKs stays (trimmed).
        assert_eq!(
            defs["z.Shared"][GVK_EXT],
            json!([{ "group": "other.io", "kind": "Gadget", "version": "v1" }])
        );
        assert!(defs.contains_key("z.Unrelated"));
        assert_eq!(
            doc["paths"]["/x"]["get"]["responses"]["200"]["schema"]["$ref"],
            "#/definitions/com.example.v1.Widget"
        );
        let mut refs = Vec::new();
        collect_refs(&doc, &mut refs);
        for r in refs {
            let (_, name) = resolve_ref(&V2_SECTIONS, r).unwrap();
            assert!(defs.contains_key(&name), "dangling {r}");
        }
    }

    /// Percent-encoded (and `~`-escaped) local `$ref`s keep their target.
    #[test]
    fn percent_encoded_refs_keep_their_component() {
        assert_eq!(
            resolve_ref(&V3_SECTIONS, "#/components/schemas/%57idget"),
            Some((0, "Widget".to_owned()))
        );
        assert_eq!(
            resolve_ref(&V3_SECTIONS, "#/components/%73chemas/a~1b~0c"),
            Some((0, "a/b~c".to_owned()))
        );
        assert_eq!(
            resolve_ref(&V2_SECTIONS, "#/definitions/a%7E1b"),
            Some((0, "a/b".to_owned()))
        );
        assert_eq!(resolve_ref(&V3_SECTIONS, "#/components/schemas/%zz"), None);
        assert_eq!(
            resolve_ref(&V3_SECTIONS, "other.json#/components/schemas/W"),
            None
        );
        let snap = ApiCatalog::builtin().snapshot();
        let v3 = json!({
            "openapi": "3.0.0", "info": {},
            "paths": { "/api/v1/namespaces/{namespace}/pods": { "get": { "responses": { "200": {
                "description": "OK",
                "content": { "application/json": { "schema": { "$ref": "#/components/schemas/%57idget" } } }
            } } } } },
            "components": { "schemas": {
                "Widget": { "type": "object", "properties": { "p": { "$ref": "#/components/schemas/P%2Fart" } } },
                "P/art": { "type": "string" },
                "Orphan": { "type": "string" }
            } }
        });
        let p = prune_v3(&snap, &v3);
        let schemas = p["components"]["schemas"].as_object().unwrap();
        assert!(schemas.contains_key("Widget"));
        assert!(!schemas.contains_key("Orphan"));
        // `%2F` decodes to a pointer separator: `P/art` is not addressed.
        assert!(!schemas.contains_key("P/art"));
        let mut v2 = sample_v2();
        v2["paths"]["/api/v1/namespaces/{namespace}/pods"]["get"]["responses"]["200"]["schema"] =
            json!({ "$ref": "#/definitions/io.k8s.api.core.v1.Pod%4Cist" });
        let p = prune_v2(&snap, &v2);
        assert!(p["definitions"].get("io.k8s.api.core.v1.PodList").is_some());
    }

    fn all_patch_types() -> Value {
        json!([
            "application/json-patch+json",
            "application/merge-patch+json",
            "application/strategic-merge-patch+json",
            "application/apply-patch+yaml",
            "application/apply-patch+cbor"
        ])
    }

    /// R3 P2-1: a v2 PATCH without its own `consumes` gets the root
    /// `consumes` restricted to the handler's PATCH types; the root (and
    /// every other operation) keeps it.
    #[test]
    fn v2_patch_materializes_filtered_root_consumes() {
        let snap = ApiCatalog::builtin().snapshot();
        let mut v2 = sample_v2();
        let mut root = all_patch_types();
        root.as_array_mut()
            .unwrap()
            .insert(0, json!("application/json"));
        v2["consumes"] = root.clone();
        v2["paths"]["/api/v1/namespaces/{name}"] = json!({
            "patch": { "responses": {} },
            "put": { "responses": {} }
        });
        v2["paths"]["/api/v1/namespaces"] = json!({
            "patch": { "consumes": ["application/apply-patch+yaml", "application/json-patch+json"], "responses": {} }
        });
        let p = prune_v2(&snap, &v2);
        assert_eq!(p["consumes"], root);
        let op = &p["paths"]["/api/v1/namespaces/{name}"];
        assert_eq!(
            op["patch"]["consumes"],
            json!(crate::rest::PATCH_MEDIA_TYPES)
        );
        assert!(op["put"].get("consumes").is_none());
        // An operation's own `consumes` overrides the root (filtered alone).
        assert_eq!(
            p["paths"]["/api/v1/namespaces"]["patch"]["consumes"],
            json!(["application/json-patch+json"])
        );
        super::super::gnostic::encode_document(&p).unwrap();
    }

    /// R3 P2-2: a v3 PATCH `requestBody.$ref` is inlined (filtered); a POST
    /// sharing the component keeps every media type, and a component only
    /// the PATCH referenced is pruned.
    #[test]
    fn v3_patch_request_body_ref_is_inlined_and_filtered() {
        let snap = ApiCatalog::builtin().snapshot();
        let content: Map<String, Value> = all_patch_types()
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                let schema = json!({ "schema": { "$ref": "#/components/schemas/Body" } });
                (t.as_str().unwrap().to_owned(), schema)
            })
            .collect();
        let body = json!({ "content": content, "required": true });
        let v3 = json!({
            "openapi": "3.0.0", "info": {},
            "paths": {
                "/api/v1/namespaces/{name}": { "patch": {
                    "requestBody": { "$ref": "#/components/requestBodies/Shared" }, "responses": {}
                } },
                "/api/v1/namespaces": { "post": {
                    "requestBody": { "$ref": "#/components/requestBodies/Shared" }, "responses": {}
                } },
                "/api/v1/namespaces/{name}/status": { "patch": {
                    "requestBody": { "$ref": "#/components/requestBodies/a~1b%20c" }, "responses": {}
                } }
            },
            "components": {
                "schemas": { "Body": { "type": "object" } },
                "requestBodies": { "Shared": body, "a/b c": { "$ref": "#/components/requestBodies/Shared" } }
            }
        });
        let p = prune_v3(&snap, &v3);
        let mut want = crate::rest::PATCH_MEDIA_TYPES.to_vec();
        want.sort_unstable();
        for path in [
            "/api/v1/namespaces/{name}",
            "/api/v1/namespaces/{name}/status",
        ] {
            let rb = &p["paths"][path]["patch"]["requestBody"];
            assert!(rb.get("$ref").is_none(), "{path}");
            assert_eq!(rb["required"], true, "{path}");
            let got: Vec<&String> = rb["content"].as_object().unwrap().keys().collect();
            assert_eq!(got, want, "{path}");
        }
        assert_eq!(
            p["paths"]["/api/v1/namespaces"]["post"]["requestBody"],
            json!({ "$ref": "#/components/requestBodies/Shared" })
        );
        let bodies = p["components"]["requestBodies"].as_object().unwrap();
        assert_eq!(bodies["Shared"], body);
        assert!(!bodies.contains_key("a/b c"));
        assert!(p["components"]["schemas"].get("Body").is_some());
        super::super::gnostic_v3::encode_document(&p).unwrap();
    }

    /// R3 P2-3: a `$ref` into a replaced definition keeps its pointer
    /// suffix (v2 and v3).
    #[test]
    fn rewritten_refs_keep_pointer_suffix() {
        let gvk = json!([{ "group": "example.com", "kind": "Widget", "version": "v1" }]);
        let spec_ref =
            |prefix: &str| json!({ "$ref": format!("{prefix}z.Widget/properties/spec") });
        let mut v2 = json!({
            "swagger": "2.0", "info": {},
            "paths": { "/x": { "get": { "responses": { "200": {
                "description": "OK", "schema": spec_ref("#/definitions/")
            } } } } },
            "definitions": {
                "z.Widget": { "type": "object", GVK_EXT: gvk },
                "z.Holder": { "properties": {
                    "a": spec_ref("#/definitions/"),
                    "b": { "$ref": "#/definitions/z.Widget/properties/a~1b%25" }
                } }
            }
        });
        let new_def = json!({ "type": "object", GVK_EXT: gvk, "properties": {
            "spec": { "type": "object" }, "a/b%": { "type": "string" }
        } });
        let extra = json!({ "paths": {}, "definitions": { "com.example.v1.Widget": new_def } });
        merge_v2(&mut v2, &extra, &["com.example.v1.".to_owned()]);
        let want = "#/definitions/com.example.v1.Widget/properties/spec";
        assert_eq!(
            v2["paths"]["/x"]["get"]["responses"]["200"]["schema"]["$ref"],
            want
        );
        assert_eq!(
            v2["definitions"]["z.Holder"]["properties"]["a"]["$ref"],
            want
        );
        assert_eq!(
            v2["definitions"]["z.Holder"]["properties"]["b"]["$ref"],
            "#/definitions/com.example.v1.Widget/properties/a~1b%25"
        );
        assert!(v2["definitions"].get("z.Widget").is_none());
        let mut v3 = json!({
            "openapi": "3.0.0", "info": {},
            "paths": { "/x": { "get": { "responses": { "200": {
                "description": "OK",
                "content": { "application/json": { "schema": spec_ref("#/components/schemas/") } }
            } } } } },
            "components": { "schemas": { "z.Widget": { "type": "object", GVK_EXT: gvk } } }
        });
        let extra = json!({ "paths": {}, "components": { "schemas": { "com.example.v1.Widget": new_def } } });
        merge_v3(&mut v3, &extra);
        assert_eq!(
            v3["paths"]["/x"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/com.example.v1.Widget/properties/spec"
        );
        assert_eq!(
            resolve_pointer(&V2_SECTIONS, "#/definitions/a~1b/properties/x"),
            Some((0, "a/b".to_owned(), "/properties/x".to_owned()))
        );
    }

    /// R3 P2-4: a bundled schema whose GVK claims move to **different**
    /// successors is kept (without the stale claims) for its `$ref`s; one
    /// whose claims all move to one successor is still replaced.
    #[test]
    fn multi_successor_schema_is_kept() {
        let gvk = |v: &str| json!({ "group": "example.com", "kind": "Widget", "version": v });
        let mut doc = json!({
            "swagger": "2.0", "info": {},
            "paths": { "/x": { "get": { "responses": { "200": {
                "description": "OK", "schema": { "$ref": "#/definitions/z.Shared" }
            } } } } },
            "definitions": {
                "z.Shared": { "type": "object", GVK_EXT: [gvk("v1"), gvk("v2")] },
                "z.Holder": { "properties": {
                    "s": { "$ref": "#/definitions/z.Shared" },
                    "o": { "$ref": "#/definitions/z.OnlyV1" }
                } },
                "z.OnlyV1": { "type": "object", GVK_EXT: [gvk("v1")] }
            }
        });
        let extra = json!({ "paths": {}, "definitions": {
            "com.example.v1.Widget": { "type": "object", GVK_EXT: [gvk("v1")] },
            "com.example.v2.Widget": { "type": "object", GVK_EXT: [gvk("v2")] }
        } });
        merge_v2(&mut doc, &extra, &["com.example.".to_owned()]);
        let defs = doc["definitions"].as_object().unwrap();
        assert_eq!(defs["z.Shared"], json!({ "type": "object" }));
        assert_eq!(
            doc["paths"]["/x"]["get"]["responses"]["200"]["schema"]["$ref"],
            "#/definitions/z.Shared"
        );
        assert_eq!(
            defs["z.Holder"]["properties"]["s"]["$ref"],
            "#/definitions/z.Shared"
        );
        assert!(!defs.contains_key("z.OnlyV1"));
        assert_eq!(
            defs["z.Holder"]["properties"]["o"]["$ref"],
            "#/definitions/com.example.v1.Widget"
        );
        let mut refs = Vec::new();
        collect_refs(&doc, &mut refs);
        for r in refs {
            let (_, name) = resolve_ref(&V2_SECTIONS, r).unwrap();
            assert!(defs.contains_key(&name), "dangling {r}");
        }
    }

    /// R4 P2-1: a PATCH `requestBody.$ref` chain resolves however long it
    /// is (8 hops — the old loop bound — and 12), and is inlined and
    /// filtered; a cyclic or dangling chain cannot be filtered, so the
    /// PATCH loses its `requestBody` instead of advertising server-side
    /// apply, while a non-PATCH operation sharing it is left alone.
    #[test]
    fn v3_patch_request_body_chains_resolve_or_fail_closed() {
        let snap = ApiCatalog::builtin().snapshot();
        let content: Map<String, Value> = all_patch_types()
            .as_array()
            .unwrap()
            .iter()
            .map(|t| (t.as_str().unwrap().to_owned(), json!({ "schema": {} })))
            .collect();
        let rb = |n: &str| json!({ "$ref": format!("#/components/requestBodies/{n}") });
        let mut bodies = Map::new();
        for (chain, hops) in [("A", 8), ("B", 12)] {
            for i in 1..hops {
                bodies.insert(format!("{chain}{i}"), rb(&format!("{chain}{}", i + 1)));
            }
            bodies.insert(format!("{chain}{hops}"), json!({ "content": content }));
        }
        bodies.insert("C1".to_owned(), rb("C2"));
        bodies.insert("C2".to_owned(), rb("C1"));
        bodies.insert("Self".to_owned(), rb("Self"));
        let op = |r: Value| json!({ "requestBody": r, "responses": {} });
        let v3 = json!({
            "openapi": "3.0.0", "info": {},
            "paths": {
                "/api/v1/namespaces/{name}": { "patch": op(rb("A1")) },
                "/api/v1/namespaces/{name}/status": { "patch": op(rb("B1")) },
                "/api/v1/namespaces/{name}/finalize": { "patch": op(rb("C1")), "put": op(rb("C1")) },
                "/api/v1/nodes/{name}": { "patch": op(rb("Self")) },
                "/api/v1/nodes/{name}/status": { "patch": op(rb("Missing")) },
                "/api/v1/nodes/{name}/proxy": { "patch": op(json!({ "$ref": "#/components/schemas/X" })) }
            },
            "components": { "schemas": {}, "requestBodies": bodies }
        });
        let p = prune_v3(&snap, &v3);
        let mut want = crate::rest::PATCH_MEDIA_TYPES.to_vec();
        want.sort_unstable();
        for path in [
            "/api/v1/namespaces/{name}",
            "/api/v1/namespaces/{name}/status",
        ] {
            let rb = &p["paths"][path]["patch"]["requestBody"];
            assert!(rb.get("$ref").is_none(), "{path}: {rb}");
            let got: Vec<&String> = rb["content"].as_object().unwrap().keys().collect();
            assert_eq!(got, want, "{path}");
        }
        for path in [
            "/api/v1/namespaces/{name}/finalize",
            "/api/v1/nodes/{name}",
            "/api/v1/nodes/{name}/status",
            "/api/v1/nodes/{name}/proxy",
        ] {
            let patch = &p["paths"][path]["patch"];
            assert!(patch.get("requestBody").is_none(), "{path}: {patch}");
        }
        assert_eq!(
            p["paths"]["/api/v1/namespaces/{name}/finalize"]["put"]["requestBody"],
            rb("C1")
        );
        let s = serde_json::to_string(&p["paths"]).unwrap();
        assert!(!s.contains("apply-patch"), "{s}");
        super::super::gnostic_v3::encode_document(&p).unwrap();
    }

    /// R4 P2-2: a retained `$ref` into a nested pointer of a superseded
    /// schema (`z.Widget/properties/legacy`) that the successor lacks keeps
    /// `z.Widget` (minus its stale GVK claim) and every `$ref` to it
    /// intact; a pointer the successor resolves (RFC 6901 `~1`, array
    /// index) still moves. Both v2 and v3.
    #[test]
    fn nested_pointer_into_superseded_schema_keeps_it() {
        let gvk = json!([{ "group": "example.com", "kind": "Widget", "version": "v1" }]);
        let old = json!({ "type": "object", GVK_EXT: gvk, "properties": {
            "legacy": { "type": "string" }, "spec": { "type": "object" }
        } });
        let new_def = json!({ "type": "object", GVK_EXT: gvk, "properties": {
            "spec": { "type": "object" }, "a/b": { "allOf": [{ "type": "string" }] }
        } });
        let check =
            |doc: &Value, prefix: &str, defs: &Map<String, Value>, at: &dyn Fn(&str) -> Value| {
                let succ = if prefix.starts_with("#/definitions/") {
                    "com.example.v1.Widget"
                } else {
                    "Widget"
                };
                assert_eq!(
                    at("legacy"),
                    json!(format!("{prefix}z.Widget/properties/legacy"))
                );
                assert_eq!(at("whole"), json!(format!("{prefix}z.Widget")));
                assert_eq!(
                    at("spec"),
                    json!(format!("{prefix}z.Widget/properties/spec"))
                );
                let kept = &defs["z.Widget"];
                assert!(kept.get(GVK_EXT).is_none(), "{kept}");
                assert_eq!(kept["properties"]["legacy"], json!({ "type": "string" }));
                assert!(defs[succ].get(GVK_EXT).is_some());
                let mut refs = Vec::new();
                collect_refs(doc, &mut refs);
                for r in refs {
                    let (_, name, suffix) = resolve_pointer(&[(prefix, "")], r).unwrap();
                    assert!(defs[&name].pointer(&suffix).is_some(), "dangling {r}");
                }
            };
        // v2: the stranded ref lives in a response; another in a definition.
        let r = |p: &str| json!({ "$ref": p });
        let mut v2 = json!({
            "swagger": "2.0", "info": {},
            "paths": { "/x": { "get": { "responses": { "200": {
                "description": "OK", "schema": r("#/definitions/z.Widget/properties/legacy")
            } } } } },
            "definitions": {
                "z.Widget": old,
                "z.Holder": { "properties": {
                    "whole": r("#/definitions/z.Widget"),
                    "spec": r("#/definitions/z.Widget/properties/spec")
                } }
            }
        });
        let extra = json!({ "paths": {}, "definitions": { "com.example.v1.Widget": new_def } });
        merge_v2(&mut v2, &extra, &["com.example.v1.".to_owned()]);
        let defs = v2["definitions"].as_object().unwrap().clone();
        let at = |k: &str| match k {
            "legacy" => v2["paths"]["/x"]["get"]["responses"]["200"]["schema"]["$ref"].clone(),
            k => defs["z.Holder"]["properties"][k]["$ref"].clone(),
        };
        check(&v2, "#/definitions/", &defs, &at);
        // v3: the stranded ref lives in a shared response component.
        let mut v3 = json!({
            "openapi": "3.0.0", "info": {}, "paths": {},
            "components": {
                "responses": { "Legacy": { "description": "OK", "content": { "application/json": {
                    "schema": r("#/components/schemas/z.Widget/properties/legacy")
                } } } },
                "schemas": {
                    "z.Widget": old,
                    "z.Holder": { "properties": {
                        "whole": r("#/components/schemas/z.Widget"),
                        "spec": r("#/components/schemas/z.Widget/properties/spec")
                    } }
                }
            }
        });
        let extra = json!({ "paths": {}, "components": { "schemas": { "Widget": new_def } } });
        merge_v3(&mut v3, &extra);
        let defs = v3["components"]["schemas"].as_object().unwrap().clone();
        let at =
            |k: &str| match k {
                "legacy" => v3["components"]["responses"]["Legacy"]["content"]["application/json"]
                    ["schema"]["$ref"]
                    .clone(),
                k => defs["z.Holder"]["properties"][k]["$ref"].clone(),
            };
        check(&v3, "#/components/schemas/", &defs, &at);
        // Every retained nested pointer resolving in the successor
        // (`~1`-escaped name, array index): the old schema is replaced —
        // unless a kept definition (`z.Legacy`) still points into it.
        let doc = |legacy: bool| {
            let mut schemas = json!({ "z.Widget": old });
            if legacy {
                schemas["z.Legacy"] = r("#/components/schemas/z.Widget/properties/legacy");
            }
            json!({
                "openapi": "3.0.0", "info": {},
                "paths": { "/y": { "get": { "responses": { "200": { "description": "OK", "content": {
                    "application/json": { "schema": r("#/components/schemas/z.Widget/properties/a~1b/allOf/0") }
                } } } } } },
                "components": { "schemas": schemas }
            })
        };
        let mut kept = doc(true);
        merge_v3(&mut kept, &extra);
        assert!(
            kept["components"]["schemas"]["z.Widget"]
                .get(GVK_EXT)
                .is_none()
        );
        let mut v3 = doc(false);
        merge_v3(&mut v3, &extra);
        assert!(v3["components"]["schemas"].get("z.Widget").is_none());
        assert_eq!(
            v3["paths"]["/y"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/Widget/properties/a~1b/allOf/0"
        );
    }
}
