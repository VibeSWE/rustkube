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

use rk_cel::{CelType, ObjectSchema, escape_cel_ident};
use serde_json::{Map, Value};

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

/// Work units charged per OpenAPI document byte parsed (one unit per this
/// many bytes).
pub const PARSE_BYTES_PER_UNIT: usize = 256;

/// The caller's work budget ran out (see [`resolve_decl_type`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetExceeded;

/// Takes `units` from `budget`, or empties it and fails.
fn charge(budget: &mut u64, units: u64) -> Result<(), BudgetExceeded> {
    match budget.checked_sub(units) {
        Some(rest) => {
            *budget = rest;
            Ok(())
        }
        None => {
            *budget = 0;
            Err(BudgetExceeded)
        }
    }
}

/// The CEL declaration type of `gvk` from its served OpenAPI v3 document:
/// `Ok(None)` when the group-version or the kind has no schema there
/// (upstream `ErrSchemaNotFound`, which type checking skips silently) or the
/// document cannot be read.
///
/// Bounded: parsing charges `budget` one unit per [`PARSE_BYTES_PER_UNIT`]
/// document bytes (before parsing) and conversion one unit per schema node
/// it builds, so the memory and time one call spends are proportional to
/// what it charged. Once `budget` would go negative the call stops with
/// [`BudgetExceeded`] (budget left at zero).
///
/// # Errors
/// [`BudgetExceeded`] when `budget` runs out.
pub fn resolve_decl_type(
    snap: &CatalogSnapshot,
    gvk: &Gvk,
    budget: &mut u64,
) -> Result<Option<CelType>, BudgetExceeded> {
    let Ok(docs) = super::docs(snap) else {
        return Ok(None);
    };
    let Some(body) = docs.v3(&gvk.openapi_v3_key()) else {
        return Ok(None);
    };
    let parse_units = u64::try_from(body.len() / PARSE_BYTES_PER_UNIT).unwrap_or(u64::MAX);
    charge(budget, parse_units.saturating_add(1))?;
    let Ok(doc) = serde_json::from_slice::<Value>(body.as_ref()) else {
        return Ok(None);
    };
    decl_type_from_document(&doc, gvk, budget)
}

/// [`resolve_decl_type`] over an already parsed OpenAPI v3 document (only
/// conversion is charged).
///
/// # Errors
/// [`BudgetExceeded`] when `budget` runs out.
pub fn decl_type_from_document(
    doc: &Value,
    gvk: &Gvk,
    budget: &mut u64,
) -> Result<Option<CelType>, BudgetExceeded> {
    let Some(schemas) = doc
        .get("components")
        .and_then(|c| c.get("schemas"))
        .and_then(Value::as_object)
    else {
        return Ok(None);
    };
    let Some((root_name, root)) = schemas.iter().find(|(_, s)| lists_gvk(s, gvk)) else {
        return Ok(None);
    };
    let mut cx = Resolver {
        schemas,
        visited: vec![root_name.as_str()],
        budget,
    };
    let converted = cx.follow(root).and_then(|(eff, pushed)| {
        if let Some(r) = pushed {
            cx.visited.push(r);
        }
        cx.decl_type(eff, true, 0)
    });
    match converted {
        Ok(t) => Ok(t),
        Err(Stop::Missing) => Ok(None),
        Err(Stop::Budget) => Err(BudgetExceeded),
    }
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

/// Why a conversion stopped.
enum Stop {
    /// A reference names no component (upstream `PopulateRefs` fails: the
    /// kind has no usable schema).
    Missing,
    /// The work budget ran out.
    Budget,
}

/// A schema as upstream `PopulateRefs` leaves it: a JSON schema, or the
/// `{type: object}` marker that replaces a reference already on the path
/// (or a schema nested beyond [`MAX_SCHEMA_DEPTH`]).
#[derive(Clone, Copy)]
enum Schema<'a> {
    Json(&'a Value),
    CycleMarker,
}

/// Converts schemas of one document, resolving references on the fly:
/// upstream `PopulateRefs` followed by `SchemaDeclType`, without copying
/// any schema (a reference is followed in place, so a component referenced
/// many times is read, never cloned) and charging one budget unit per node.
struct Resolver<'a, 'b> {
    schemas: &'a Map<String, Value>,
    /// References on the current path (the root under its bare component
    /// name, as upstream marks it).
    visited: Vec<&'a str>,
    budget: &'b mut u64,
}

impl<'a> Resolver<'a, '_> {
    /// Upstream `PopulateRefs` for one schema: its own `$ref` (or the first
    /// `allOf` member's) replaced by the referenced component, or by the
    /// cycle marker when that reference is already on the path. Returns the
    /// effective schema and the reference to push while converting it.
    fn follow(&self, s: &'a Value) -> Result<(Schema<'a>, Option<&'a str>), Stop> {
        let Some(r) = ref_of(s) else {
            return Ok((Schema::Json(s), None));
        };
        if self.visited.contains(&r) {
            return Ok((Schema::CycleMarker, None));
        }
        let target = self
            .schemas
            .get(r.strip_prefix(REF_PREFIX).unwrap_or(r))
            .ok_or(Stop::Missing)?;
        Ok((Schema::Json(target), Some(r)))
    }

    /// The effective schema of a child (properties, `additionalProperties`,
    /// `items`) and its conversion.
    fn child(&mut self, s: &'a Value, depth: usize) -> Result<Option<CelType>, Stop> {
        if depth > MAX_SCHEMA_DEPTH {
            return self.decl_type(Schema::CycleMarker, false, depth);
        }
        let (eff, pushed) = self.follow(s)?;
        if let Some(r) = pushed {
            self.visited.push(r);
        }
        let embedded = matches!(eff, Schema::Json(v) if is_embedded_resource(v));
        let res = self.decl_type(eff, embedded, depth);
        if pushed.is_some() {
            self.visited.pop();
        }
        res
    }

    /// A child's effective schema for the `WithTypeAndObjectMeta` checks.
    fn peek(&self, s: Option<&'a Value>) -> Option<&'a Value> {
        match self.follow(s?) {
            Ok((Schema::Json(v), _)) => Some(v),
            _ => None,
        }
    }

    /// Upstream `common.SchemaDeclType(s, isResourceRoot)` (types only; the
    /// size estimates feed cost estimation, which type checking does not
    /// use). A resource root or embedded resource gets `kind`, `apiVersion`
    /// and `metadata{name, generateName}` unless it already declares them as
    /// strings / an object (upstream `WithTypeAndObjectMeta`).
    fn decl_type(
        &mut self,
        s: Schema<'a>,
        resource_root: bool,
        depth: usize,
    ) -> Result<Option<CelType>, Stop> {
        charge(self.budget, 1).map_err(|BudgetExceeded| Stop::Budget)?;
        let Schema::Json(s) = s else {
            // `{type: object}`: an object without properties (a resource
            // root never reaches here: the marker replaces children only).
            return Ok(Some(CelType::object(ObjectSchema::new())));
        };
        if is_int_or_string(s) {
            return Ok(Some(CelType::Dyn));
        }
        let props = s.get("properties").and_then(Value::as_object);
        let add_meta = resource_root && !self.declares_type_and_object_meta(props);
        match type_of(s) {
            "array" => {
                let Some(items) = s.get("items").filter(|i| i.is_object()) else {
                    return Ok(None);
                };
                Ok(self.child(items, depth + 1)?.map(CelType::list))
            }
            "object" => {
                if let Some(ap) = s.get("additionalProperties").filter(|a| a.is_object()) {
                    return Ok(self
                        .child(ap, depth + 1)?
                        .map(|v| CelType::map(CelType::string(), v)));
                }
                let mut obj = ObjectSchema::new();
                for (name, prop) in props.into_iter().flatten() {
                    if add_meta && matches!(name.as_str(), "kind" | "apiVersion" | "metadata") {
                        continue;
                    }
                    let Some(ty) = self.child(prop, depth + 1)? else {
                        continue;
                    };
                    if escape_cel_ident(name).is_some() {
                        obj = obj.with_field(name.as_str(), ty);
                    }
                }
                if add_meta {
                    charge(self.budget, 3).map_err(|BudgetExceeded| Stop::Budget)?;
                    let meta = ObjectSchema::new()
                        .with_field("name", CelType::string())
                        .with_field("generateName", CelType::string());
                    obj = obj
                        .with_field("kind", CelType::string())
                        .with_field("apiVersion", CelType::string())
                        .with_field("metadata", CelType::object(meta));
                }
                Ok(Some(CelType::object(obj)))
            }
            // `WithTypeAndObjectMeta` adds properties, which only an object
            // reads; for any other type it changes nothing.
            "string" => Ok(Some(match s.get("format").and_then(Value::as_str) {
                Some("byte") => CelType::bytes(),
                Some("duration") => CelType::Duration,
                Some("date" | "date-time") => CelType::Timestamp,
                _ => CelType::string(),
            })),
            "boolean" => Ok(Some(CelType::Bool)),
            "number" => Ok(Some(CelType::Double)),
            "integer" => Ok(Some(CelType::Int)),
            _ => Ok(None),
        }
    }

    /// Upstream `WithTypeAndObjectMeta`'s "already declared" test: `kind`
    /// and `apiVersion` strings and a `metadata` object with `name` and
    /// `generateName` strings (read through references, as after
    /// `PopulateRefs`).
    fn declares_type_and_object_meta(&self, props: Option<&'a Map<String, Value>>) -> bool {
        let Some(props) = props else {
            return false;
        };
        let meta = self.peek(props.get("metadata"));
        let meta_props = meta.and_then(|m| m.get("properties"));
        has_type(self.peek(props.get("kind")), "string")
            && has_type(self.peek(props.get("apiVersion")), "string")
            && has_type(meta, "object")
            && meta_props.is_some_and(Value::is_object)
            && has_type(self.peek(meta_props.and_then(|p| p.get("name"))), "string")
            && has_type(
                self.peek(meta_props.and_then(|p| p.get("generateName"))),
                "string",
            )
    }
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

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::catalog::ApiCatalog;

    /// Resolution without a meaningful budget.
    fn unbounded(doc: &Value, gvk: &Gvk) -> Option<CelType> {
        let mut unbounded = u64::MAX;
        decl_type_from_document(doc, gvk, &mut unbounded).unwrap()
    }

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
        let t = unbounded(&doc(), &Gvk::new("example.com", "v1", "Widget")).unwrap();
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
        assert!(unbounded(&doc(), &Gvk::new("example.com", "v1", "Gadget")).is_none());
        let snap = ApiCatalog::builtin().snapshot();
        let widget = Gvk::new("example.com", "v1", "Widget");
        let mut unbounded = u64::MAX;
        assert_eq!(resolve_decl_type(&snap, &widget, &mut unbounded), Ok(None));
    }

    #[test]
    fn resolves_built_in_deployment_from_the_served_document() {
        let snap = ApiCatalog::builtin().snapshot();
        let mut budget = 200_000;
        let t = resolve_decl_type(&snap, &Gvk::new("apps", "v1", "Deployment"), &mut budget)
            .unwrap()
            .unwrap();
        assert!(budget > 0, "a Deployment fits the controller's budget");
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

    /// `depth` levels of components, each with `fanout` properties
    /// referencing the next level: `fanout^depth` schema nodes once inlined.
    fn exponential_doc(depth: usize, fanout: usize) -> Value {
        let mut schemas = Map::new();
        for level in 0..depth {
            let props: Map<String, Value> = (0..fanout)
                .map(|i| {
                    let next = if level + 1 == depth {
                        json!({ "type": "string" })
                    } else {
                        json!({ "$ref": format!("#/components/schemas/l{}", level + 1) })
                    };
                    (format!("f{i}"), next)
                })
                .collect();
            let mut s = json!({ "type": "object", "properties": props });
            if level == 0 {
                s["x-kubernetes-group-version-kind"] =
                    json!([{ "group": "example.com", "version": "v1", "kind": "Bomb" }]);
            }
            schemas.insert(format!("l{level}"), s);
        }
        json!({ "components": { "schemas": schemas } })
    }

    /// RC16FB-03-E: resolution is charged one unit per schema node it
    /// builds, exactly, and stops at the budget: a schema whose references
    /// inline to 4^16 nodes fails after spending its budget, deterministically,
    /// instead of materialising the expansion.
    #[test]
    fn rc17_fb03e_resolution_is_bounded_by_the_budget() {
        let bomb = Gvk::new("example.com", "v1", "Bomb");
        // 1 + 4 + 16 + 64 objects and 256 strings for depth 4, plus the
        // root's kind, apiVersion and metadata.
        let small = exponential_doc(4, 4);
        let need = 341 + 3;
        let mut exact = need;
        assert!(
            decl_type_from_document(&small, &bomb, &mut exact)
                .unwrap()
                .is_some()
        );
        assert_eq!(exact, 0, "charged exactly one unit per node");
        let mut short = need - 1;
        assert_eq!(
            decl_type_from_document(&small, &bomb, &mut short),
            Err(BudgetExceeded)
        );
        assert_eq!(short, 0);

        let huge = exponential_doc(16, 4);
        for _ in 0..2 {
            let mut budget = 100_000;
            assert_eq!(
                decl_type_from_document(&huge, &bomb, &mut budget),
                Err(BudgetExceeded)
            );
            assert_eq!(budget, 0);
        }
    }

    /// RC16FB-03-E: the served document is charged by size before it is
    /// parsed, so a budget too small for the document parses nothing.
    #[test]
    fn rc17_fb03e_document_parse_is_charged_up_front() {
        let snap = ApiCatalog::builtin().snapshot();
        let mut budget = 1;
        assert_eq!(
            resolve_decl_type(&snap, &Gvk::new("apps", "v1", "Deployment"), &mut budget),
            Err(BudgetExceeded)
        );
    }
}
