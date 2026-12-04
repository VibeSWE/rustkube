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
//! (`swagger: "2.0"` / `openapi: 3.x`, object-typed `info` / `paths` /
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
        .is_some_and(|v| v.starts_with("3."))
    {
        return Err(bad(format!("{what}: `openapi` must be 3.x")));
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
        .filter(|e| {
            let f = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
            served.contains(&(f("group"), f("version"), f("kind")))
        })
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

/// RFC 6901 unescaping of one reference token.
fn unescape_pointer(s: &str) -> String {
    s.replace("~1", "/").replace("~0", "~")
}

/// `(section index, component name)` a local `$ref` points into.
fn resolve_ref(sections: &[(&str, &str)], r: &str) -> Option<(usize, String)> {
    sections.iter().enumerate().find_map(|(i, (prefix, _))| {
        let rest = r.strip_prefix(prefix)?;
        let name = rest.split('/').next().unwrap_or("");
        (!name.is_empty()).then(|| (i, unescape_pointer(name)))
    })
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

/// Keeps served paths (and `x-` path extensions), dropping those of
/// group-versions installed after the bundle was loaded (regenerated
/// instead).
fn prune_paths(snap: &CatalogSnapshot, paths: &Map<String, Value>) -> Map<String, Value> {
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

/// Prunes a Swagger 2.0 document to `snap`.
pub(crate) fn prune_v2(snap: &CatalogSnapshot, doc: &Value) -> Value {
    let Value::Object(m) = doc else {
        return doc.clone();
    };
    let served = served_gvks(snap);
    let empty = Map::new();
    let paths = Value::Object(prune_paths(
        snap,
        m.get("paths").and_then(Value::as_object).unwrap_or(&empty),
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
    let paths = Value::Object(prune_paths(
        snap,
        m.get("paths").and_then(Value::as_object).unwrap_or(&empty),
    ));
    let comps = m
        .get("components")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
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
/// names always, existing ones only when `owned` claims them.
fn merge_map(dst: &mut Map<String, Value>, key: &str, add: Option<&Value>, owned: &[String]) {
    let Some(Value::Object(add)) = add else {
        return;
    };
    let entry = dst
        .entry(key.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(dst) = entry else {
        return;
    };
    for (k, v) in add {
        if !dst.contains_key(k) || owned.iter().any(|p| k.starts_with(p.as_str())) {
            dst.insert(k.clone(), v.clone());
        }
    }
}

/// Merges generated `extra` into bundled `doc` (v2): paths / definitions
/// the bundle lacks are added; definitions under an `owned` prefix (kinds
/// of group-versions installed after the bundle was loaded) replace the
/// bundled ones.
pub(crate) fn merge_v2(doc: &mut Value, extra: &Value, owned: &[String]) {
    let Value::Object(dst) = doc else {
        return;
    };
    merge_map(dst, "paths", extra.get("paths"), &[]);
    merge_map(dst, "definitions", extra.get("definitions"), owned);
}

/// Merges generated `extra` into bundled `doc` (v3): paths and
/// `components.schemas` the bundle lacks are added.
pub(crate) fn merge_v3(doc: &mut Value, extra: &Value) {
    let Value::Object(dst) = doc else {
        return;
    };
    merge_map(dst, "paths", extra.get("paths"), &[]);
    let comps = dst
        .entry("components".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(c) = comps {
        merge_map(
            c,
            "schemas",
            extra.get("components").and_then(|c| c.get("schemas")),
            &[],
        );
    }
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
}
