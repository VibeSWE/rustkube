//! CEL declaration types of served kinds, for `ValidatingAdmissionPolicy`
//! type checking (`status.typeChecking`).
//!
//! Ports of the pieces upstream kube-controller-manager's policy type
//! checker resolves types with (v1.37.3):
//!
//! * [`kinds_for`]: `RESTMapper.KindsFor` over the served discovery view (an
//!   empty group or version matches any, the resource matches its plural or
//!   singular name, lowercased);
//! * [`resolve_decl_type`]: `resolver.ClientDiscoveryResolver` (the served
//!   `/openapi/v3/<api|apis/group>/<version>` document, the component schema
//!   whose `x-kubernetes-group-version-kind` lists the kind), its
//!   `PopulateRefs` (`$ref`, or a `$ref` inside `allOf`, replaced by the
//!   referenced schema through `properties`, `additionalProperties` and
//!   `items`; a reference already on the path becomes `{type: object}`), and
//!   `common.SchemaDeclType(schema, isResourceRoot=true)` (an
//!   int-or-string is `dyn`, a property without a CEL type is dropped, a
//!   resource root or embedded resource gets `kind` / `apiVersion` /
//!   `metadata{name, generateName}` unless it declares them).
//!
//! Everything is synchronous over one immutable [`CatalogSnapshot`]: callers
//! hold no lock while resolving.

use std::borrow::Cow;

use rk_cel::{CelType, ObjectSchema, escape_cel_ident};
use serde_json::{Map, Value, json};

use crate::catalog::CatalogSnapshot;

/// `#/components/schemas/` prefix of an OpenAPI v3 component reference.
const REF_PREFIX: &str = "#/components/schemas/";
/// Schema nesting beyond which resolution stops (a stand-in for the cycle
/// marker; only a pathological schema reaches it).
const MAX_SCHEMA_DEPTH: usize = 128;

/// A group, version and kind; ordered like upstream `sortGVKList` (group,
/// then version, then kind).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Gvk {
    /// API group (`""` = core).
    pub group: String,
    /// API version.
    pub version: String,
    /// Kind.
    pub kind: String,
}

impl Gvk {
    /// Builds a [`Gvk`].
    #[must_use]
    pub fn new(group: &str, version: &str, kind: &str) -> Self {
        Self {
            group: group.to_owned(),
            version: version.to_owned(),
            kind: kind.to_owned(),
        }
    }

    /// The `/openapi/v3/` key of the kind's group-version.
    #[must_use]
    pub fn openapi_v3_key(&self) -> String {
        if self.group.is_empty() {
            format!("api/{}", self.version)
        } else {
            format!("apis/{}/{}", self.group, self.version)
        }
    }
}

/// `RESTMapper.KindsFor(group, version, resource)` over the served
/// discovery view of `snap`, in discovery priority order.
#[must_use]
pub fn kinds_for(snap: &CatalogSnapshot, group: &str, version: &str, resource: &str) -> Vec<Gvk> {
    let resource = resource.to_ascii_lowercase();
    let mut out = Vec::new();
    for g in snap.served_groups() {
        if !group.is_empty() && g.name != group {
            continue;
        }
        for v in &g.versions {
            if !version.is_empty() && v.version != version {
                continue;
            }
            for r in &v.resources {
                if r.resource.contains('/') {
                    continue;
                }
                if resource.is_empty() || r.resource == resource || r.singular == resource {
                    let gvk = Gvk::new(&g.name, &v.version, &r.kind);
                    if !out.contains(&gvk) {
                        out.push(gvk);
                    }
                }
            }
        }
    }
    out
}

/// The CEL declaration type of `gvk` from its served OpenAPI v3 document,
/// or `None` when the group-version or the kind has no schema there (upstream
/// `ErrSchemaNotFound`, which type checking skips silently) or the document
/// cannot be read.
#[must_use]
pub fn resolve_decl_type(snap: &CatalogSnapshot, gvk: &Gvk) -> Option<CelType> {
    let docs = super::docs(snap).ok()?;
    let body = docs.v3(&gvk.openapi_v3_key())?;
    let doc: Value = serde_json::from_slice(body).ok()?;
    decl_type_from_document(&doc, gvk)
}

/// [`resolve_decl_type`] over an already parsed OpenAPI v3 document.
#[must_use]
pub fn decl_type_from_document(doc: &Value, gvk: &Gvk) -> Option<CelType> {
    let schemas = doc.get("components")?.get("schemas")?.as_object()?;
    let root_name = schemas
        .iter()
        .find(|(_, s)| lists_gvk(s, gvk))
        .map(|(name, _)| name.as_str())?;
    let root = populate_refs(schemas, root_name)?;
    decl_type(&root, true)
}

/// Whether schema `s` lists `gvk` in `x-kubernetes-group-version-kind`.
fn lists_gvk(s: &Value, gvk: &Gvk) -> bool {
    let Some(list) = s
        .get("x-kubernetes-group-version-kind")
        .and_then(Value::as_array)
    else {
        return false;
    };
    list.iter().any(|g| {
        let field = |k: &str| g.get(k).and_then(Value::as_str).unwrap_or("");
        field("group") == gvk.group && field("version") == gvk.version && field("kind") == gvk.kind
    })
}

/// Upstream `resolver.PopulateRefs(schemaOf, rootRef)`: the component
/// `root_name` with every reached reference inlined. The root is marked
/// visited under its bare component name, as upstream marks it.
fn populate_refs(schemas: &Map<String, Value>, root_name: &str) -> Option<Value> {
    let root = schemas.get(root_name)?;
    let mut visited = vec![root_name.to_owned()];
    populate(schemas, &mut visited, root, 0)
}

fn populate(
    schemas: &Map<String, Value>,
    visited: &mut Vec<String>,
    schema: &Value,
    depth: usize,
) -> Option<Value> {
    if depth > MAX_SCHEMA_DEPTH {
        return Some(json!({ "type": ["object"] }));
    }
    let reference = ref_of(schema);
    let mut result = match reference {
        Some(r) if visited.iter().any(|v| v == r) => {
            return Some(json!({ "type": ["object"] }));
        }
        Some(r) => {
            visited.push(r.to_owned());
            schemas
                .get(r.strip_prefix(REF_PREFIX).unwrap_or(r))?
                .clone()
        }
        None => schema.clone(),
    };
    let populated = populate_children(schemas, visited, &mut result, depth);
    if reference.is_some() {
        visited.pop();
    }
    populated.map(|()| result)
}

/// Inlines references under `properties`, `additionalProperties` (a schema)
/// and `items` (a single schema) of `result`.
fn populate_children(
    schemas: &Map<String, Value>,
    visited: &mut Vec<String>,
    result: &mut Value,
    depth: usize,
) -> Option<()> {
    let Some(obj) = result.as_object_mut() else {
        return Some(());
    };
    if let Some(props) = obj.get_mut("properties").and_then(Value::as_object_mut) {
        for prop in props.values_mut() {
            *prop = populate(schemas, visited, prop, depth + 1)?;
        }
    }
    for key in ["additionalProperties", "items"] {
        if let Some(child) = obj.get_mut(key).filter(|c| c.is_object()) {
            *child = populate(schemas, visited, child, depth + 1)?;
        }
    }
    Some(())
}

/// Upstream `refOf`: the schema's own `$ref`, else the first `allOf`
/// member's (recursively).
fn ref_of(schema: &Value) -> Option<&str> {
    if let Some(r) = schema
        .get("$ref")
        .and_then(Value::as_str)
        .filter(|r| !r.is_empty())
    {
        return Some(r);
    }
    schema.get("allOf")?.as_array()?.iter().find_map(ref_of)
}

/// The first entry of the schema's `type`.
fn type_of(s: &Value) -> &str {
    match s.get("type") {
        Some(Value::String(t)) => t,
        Some(Value::Array(ts)) => ts.first().and_then(Value::as_str).unwrap_or(""),
        _ => "",
    }
}

fn has_type(s: Option<&Value>, want: &str) -> bool {
    match s.and_then(|s| s.get("type")) {
        Some(Value::String(t)) => t == want,
        Some(Value::Array(ts)) => ts.iter().any(|t| t.as_str() == Some(want)),
        _ => false,
    }
}

fn extension(s: &Value, key: &str) -> bool {
    s.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn is_int_or_string(s: &Value) -> bool {
    s.get("format").and_then(Value::as_str) == Some("int-or-string")
        || extension(s, "x-kubernetes-int-or-string")
}

fn is_embedded_resource(s: &Value) -> bool {
    extension(s, "x-kubernetes-embedded-resource")
}

/// Upstream `common.WithTypeAndObjectMeta`.
fn with_type_and_object_meta(s: &Value) -> Cow<'_, Value> {
    let props = s.get("properties").and_then(Value::as_object);
    let meta = props.and_then(|p| p.get("metadata"));
    let meta_props = meta.and_then(|m| m.get("properties"));
    let complete = props.is_some()
        && has_type(props.and_then(|p| p.get("kind")), "string")
        && has_type(props.and_then(|p| p.get("apiVersion")), "string")
        && has_type(meta, "object")
        && meta_props.is_some_and(Value::is_object)
        && has_type(meta_props.and_then(|p| p.get("name")), "string")
        && has_type(meta_props.and_then(|p| p.get("generateName")), "string");
    if complete {
        return Cow::Borrowed(s);
    }
    let mut result = s.clone();
    let mut new_props = props.cloned().unwrap_or_default();
    new_props.insert("kind".to_owned(), json!({ "type": ["string"] }));
    new_props.insert("apiVersion".to_owned(), json!({ "type": ["string"] }));
    new_props.insert(
        "metadata".to_owned(),
        json!({
            "type": ["object"],
            "properties": {
                "name": { "type": ["string"] },
                "generateName": { "type": ["string"] },
            },
        }),
    );
    if let Some(obj) = result.as_object_mut() {
        obj.insert("properties".to_owned(), Value::Object(new_props));
    }
    Cow::Owned(result)
}

/// Upstream `common.SchemaDeclType(s, isResourceRoot)` (types only; the
/// size estimates feed cost estimation, which type checking does not use).
fn decl_type(s: &Value, resource_root: bool) -> Option<CelType> {
    if is_int_or_string(s) {
        return Some(CelType::Dyn);
    }
    let s = if resource_root {
        with_type_and_object_meta(s)
    } else {
        Cow::Borrowed(s)
    };
    match type_of(&s) {
        "array" => {
            let items = s.get("items").filter(|i| i.is_object())?;
            decl_type(items, is_embedded_resource(items)).map(CelType::list)
        }
        "object" => {
            if let Some(ap) = s.get("additionalProperties").filter(|a| a.is_object()) {
                return decl_type(ap, is_embedded_resource(ap))
                    .map(|v| CelType::map(CelType::string(), v));
            }
            let mut obj = ObjectSchema::new();
            if let Some(props) = s.get("properties").and_then(Value::as_object) {
                for (name, prop) in props {
                    let Some(ty) = decl_type(prop, is_embedded_resource(prop)) else {
                        continue;
                    };
                    if escape_cel_ident(name).is_some() {
                        obj = obj.with_field(name.as_str(), ty);
                    }
                }
            }
            Some(CelType::object(obj))
        }
        "string" => Some(match s.get("format").and_then(Value::as_str) {
            Some("byte") => CelType::bytes(),
            Some("duration") => CelType::Duration,
            Some("date" | "date-time") => CelType::Timestamp,
            _ => CelType::string(),
        }),
        "boolean" => Some(CelType::Bool),
        "number" => Some(CelType::Double),
        "integer" => Some(CelType::Int),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::catalog::ApiCatalog;

    fn field(t: &CelType, name: &str) -> CelType {
        let CelType::Object(o) = t else {
            panic!("not an object: {t:?}");
        };
        o.field(name)
            .cloned()
            .unwrap_or_else(|| panic!("no {name}"))
    }

    fn doc() -> Value {
        json!({ "components": { "schemas": {
            "w.Widget": {
                "type": "object",
                "x-kubernetes-group-version-kind": [
                    { "group": "example.com", "version": "v1", "kind": "Widget" }
                ],
                "properties": {
                    "apiVersion": { "type": "string" },
                    "kind": { "type": "string" },
                    "metadata": { "allOf": [{ "$ref": "#/components/schemas/meta.ObjectMeta" }], "default": {} },
                    "spec": { "$ref": "#/components/schemas/w.Spec" },
                },
            },
            "meta.ObjectMeta": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "generateName": { "type": "string" },
                    "labels": { "type": "object", "additionalProperties": { "type": "string", "default": "" } },
                    "creationTimestamp": { "$ref": "#/components/schemas/meta.Time" },
                },
            },
            "meta.Time": { "type": "string", "format": "date-time" },
            "q.Quantity": { "oneOf": [{ "type": "string" }, { "type": "number" }] },
            "w.Spec": {
                "type": "object",
                "properties": {
                    "replicas": { "type": "integer", "format": "int32" },
                    "ratio": { "type": "number" },
                    "surge": { "$ref": "#/components/schemas/is.IntOrString" },
                    "limits": { "type": "object", "additionalProperties": { "$ref": "#/components/schemas/q.Quantity" } },
                    "child": { "$ref": "#/components/schemas/w.Spec" },
                    "data": { "type": "string", "format": "byte" },
                    "timeout": { "type": "string", "format": "duration" },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "template": { "type": "object", "x-kubernetes-embedded-resource": true, "properties": { "x": { "type": "boolean" } } },
                },
            },
            "is.IntOrString": { "type": "string", "format": "int-or-string" },
        }}})
    }

    #[test]
    fn resolves_refs_and_types_like_schema_decl_type() {
        let t = decl_type_from_document(&doc(), &Gvk::new("example.com", "v1", "Widget")).unwrap();
        let spec = field(&t, "spec");
        assert_eq!(field(&spec, "replicas"), CelType::Int);
        assert_eq!(field(&spec, "ratio"), CelType::Double);
        assert_eq!(field(&spec, "surge"), CelType::Dyn, "int-or-string is dyn");
        assert_eq!(field(&spec, "data"), CelType::bytes());
        assert_eq!(field(&spec, "timeout"), CelType::Duration);
        assert_eq!(field(&spec, "tags"), CelType::list(CelType::string()));
        let CelType::Object(o) = &spec else { panic!() };
        assert!(
            o.field("limits").is_none(),
            "a Quantity map has no CEL type"
        );
        // A reference already on the path becomes `{type: object}`.
        let CelType::Object(child) = field(&spec, "child") else {
            panic!()
        };
        assert!(child.fields().is_empty());
        // `allOf: [$ref]` metadata is kept whole (it declares name and generateName).
        let meta = field(&t, "metadata");
        assert_eq!(
            field(&meta, "labels"),
            CelType::map(CelType::string(), CelType::string())
        );
        assert_eq!(field(&meta, "creationTimestamp"), CelType::Timestamp);
        // An embedded resource gets kind, apiVersion and metadata{name, generateName}.
        let template = field(&spec, "template");
        assert_eq!(field(&template, "x"), CelType::Bool);
        assert_eq!(field(&template, "kind"), CelType::string());
        assert_eq!(
            field(&field(&template, "metadata"), "generateName"),
            CelType::string()
        );
    }

    #[test]
    fn unknown_kind_or_group_version_has_no_type() {
        assert!(
            decl_type_from_document(&doc(), &Gvk::new("example.com", "v1", "Gadget")).is_none()
        );
        let snap = ApiCatalog::builtin().snapshot();
        assert!(resolve_decl_type(&snap, &Gvk::new("example.com", "v1", "Widget")).is_none());
    }

    #[test]
    fn resolves_built_in_deployment_from_the_served_document() {
        let snap = ApiCatalog::builtin().snapshot();
        let t = resolve_decl_type(&snap, &Gvk::new("apps", "v1", "Deployment")).unwrap();
        let spec = field(&t, "spec");
        assert_eq!(field(&spec, "replicas"), CelType::Int);
        let strategy = field(&field(&spec, "strategy"), "rollingUpdate");
        assert_eq!(field(&strategy, "maxSurge"), CelType::Dyn);
        let meta = field(&t, "metadata");
        assert_eq!(field(&meta, "creationTimestamp"), CelType::Timestamp);
    }

    #[test]
    fn kinds_for_matches_rest_mapper() {
        let snap = ApiCatalog::builtin().snapshot();
        assert_eq!(
            kinds_for(&snap, "apps", "v1", "deployments"),
            vec![Gvk::new("apps", "v1", "Deployment")]
        );
        assert_eq!(
            kinds_for(&snap, "apps", "v1", "Deployment"),
            vec![Gvk::new("apps", "v1", "Deployment")],
            "singular, lowercased"
        );
        assert!(kinds_for(&snap, "apps", "v1", "nope").is_empty());
        // An empty group matches every group (core and events.k8s.io events).
        let events = kinds_for(&snap, "", "v1", "events");
        assert!(events.contains(&Gvk::new("", "v1", "Event")), "{events:?}");
        assert!(
            events.contains(&Gvk::new("events.k8s.io", "v1", "Event")),
            "{events:?}"
        );
    }
}
