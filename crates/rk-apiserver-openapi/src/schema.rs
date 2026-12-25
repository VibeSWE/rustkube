//! OpenAPI v2 `definitions` / v3 `components.schemas` generated from the
//! compiled `xtask apigen` descriptor tables (no hand-written schemas).
//!
//! * Structs become `{"type": "object", "properties", "required"}`; inline
//!   (embedded) structs such as `TypeMeta` are flattened.
//! * `required`, definition / property `description`s, property
//!   `default`s and `+enum` values (on the property, its array items or its
//!   map values, like `openapi-gen`) come from the pinned upstream schemas
//!   ([`super::meta`]):
//!   Kubernetes' explicit `required` lists (`DeploymentSpec`:
//!   `selector`, `template`) cannot be inferred from serialization flags.
//!   Only a type upstream does not define falls back to the `openapi-gen`
//!   heuristic (neither `+optional` nor `omitempty` / `omitzero`). v3 carries
//!   every upstream default; Swagger 2.0 (where upstream publishes none)
//!   carries the non-zero scalar ones (`ContainerPort.protocol: "TCP"`).
//! * Well-known types map to upstream's named definitions (`Time`,
//!   `MicroTime`, `Quantity`, `IntOrString`, `FieldsV1`, `RawExtension`) or
//!   inline primitives (`Duration` → `string`).
//! * Strategic-merge and server-side-apply metadata become
//!   `x-kubernetes-patch-strategy`, `x-kubernetes-patch-merge-key`,
//!   `x-kubernetes-list-type`, `x-kubernetes-list-map-keys` and
//!   `x-kubernetes-map-type`; served kinds carry
//!   `x-kubernetes-group-version-kind`.
//! * v3 wraps a `$ref` that has siblings in `allOf` (a JSON-Schema `$ref`
//!   ignores its siblings), like `kube-openapi`'s v3 builder.

use std::collections::{BTreeMap, BTreeSet};

use rk_api_meta::schema::{
    FieldDesc, INLINE, Kind, ListType, MSG_JSON_UNION_MASK, MSG_STRUCT_ATOMIC, MSG_STRUCT_GRANULAR,
    MapType, MsgId, OMIT_EMPTY, OMIT_ZERO, OPTIONAL, PATCH_MERGE, PATCH_REPLACE, PATCH_RETAIN_KEYS,
    Shape, SmpMeta,
};
use serde_json::{Map, Value, json};

use crate::meta;
use crate::tables::{self, SchemaGroup};

/// `metav1.Time`.
pub const TIME: &str = "io.k8s.apimachinery.pkg.apis.meta.v1.Time";
/// `metav1.MicroTime`.
pub const MICRO_TIME: &str = "io.k8s.apimachinery.pkg.apis.meta.v1.MicroTime";
/// `resource.Quantity`.
pub const QUANTITY: &str = "io.k8s.apimachinery.pkg.api.resource.Quantity";
/// `intstr.IntOrString`.
pub const INT_OR_STRING: &str = "io.k8s.apimachinery.pkg.util.intstr.IntOrString";
/// `metav1.FieldsV1`.
pub const FIELDS_V1: &str = "io.k8s.apimachinery.pkg.apis.meta.v1.FieldsV1";
/// `runtime.RawExtension`.
pub const RAW_EXTENSION: &str = "io.k8s.apimachinery.pkg.runtime.RawExtension";
/// `metav1.Patch` (PATCH request bodies).
pub const PATCH: &str = "io.k8s.apimachinery.pkg.apis.meta.v1.Patch";
/// `apiextensions/v1.JSON` (arbitrary JSON value; untyped schema).
pub const JSON: &str = "io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1.JSON";

/// Which OpenAPI dialect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    /// Swagger 2.0 (`#/definitions/`).
    V2,
    /// OpenAPI 3.0 (`#/components/schemas/`).
    V3,
}

impl Flavor {
    /// The local reference prefix.
    pub const fn ref_prefix(self) -> &'static str {
        match self {
            Self::V2 => "#/definitions/",
            Self::V3 => "#/components/schemas/",
        }
    }

    /// `{"$ref": "<prefix><name>"}`.
    pub fn reference(self, name: &str) -> Value {
        let mut r = String::with_capacity(self.ref_prefix().len() + name.len());
        r.push_str(self.ref_prefix());
        r.push_str(name);
        json!({ "$ref": r })
    }
}

/// A `x-kubernetes-group-version-kind` entry.
pub fn gvk_value(group: &str, version: &str, kind: &str) -> Value {
    json!({ "group": group, "kind": kind, "version": version })
}

fn special(name: &str, flavor: Flavor) -> Option<Value> {
    Some(match (name, flavor) {
        (TIME, _) => json!({
            "description": "Time is a wrapper around time.Time which supports correct marshaling to YAML and JSON.  Wrappers are provided for many of the factory methods that the time package offers.",
            "format": "date-time",
            "type": "string"
        }),
        (MICRO_TIME, _) => json!({
            "description": "MicroTime is version of Time with microsecond level precision.",
            "format": "date-time",
            "type": "string"
        }),
        (QUANTITY, Flavor::V2) => json!({
            "description": "Quantity is a fixed-point representation of a number.",
            "type": "string"
        }),
        (QUANTITY, Flavor::V3) => json!({
            "description": "Quantity is a fixed-point representation of a number.",
            "oneOf": [{ "type": "string" }, { "type": "number" }]
        }),
        (INT_OR_STRING, Flavor::V2) => json!({
            "description": "IntOrString is a type that can hold an int32 or a string.",
            "format": "int-or-string",
            "type": "string"
        }),
        (INT_OR_STRING, Flavor::V3) => json!({
            "description": "IntOrString is a type that can hold an int32 or a string.",
            "format": "int-or-string",
            "oneOf": [{ "type": "integer" }, { "type": "string" }]
        }),
        (FIELDS_V1, _) => json!({
            "description": "FieldsV1 stores a set of fields in a data structure like a Trie, in JSON format.",
            "type": "object"
        }),
        (RAW_EXTENSION, _) => json!({
            "description": "RawExtension is used to hold extensions in external versions.",
            "type": "object"
        }),
        (PATCH, _) => json!({
            "description": "Patch is provided to give a concrete name and type to the Kubernetes PATCH request body.",
            "type": "object"
        }),
        (JSON, _) => json!({
            "description": "JSON represents any valid JSON value. These types are supported: bool, int64, float64, string, []interface{}, map[string]interface{} and nil."
        }),
        _ => return None,
    })
}

/// Collects reachable definitions (see the module docs).
#[derive(Debug)]
pub struct Definitions<'a> {
    flavor: Flavor,
    meta: &'a meta::MetaMap,
    gvks: BTreeMap<MsgId, Vec<Value>>,
    out: BTreeMap<String, Value>,
    queue: Vec<MsgId>,
    seen: BTreeSet<MsgId>,
}

impl<'a> Definitions<'a> {
    /// A builder; `gvks` are the served `x-kubernetes-group-version-kind`s
    /// per message.
    pub fn new(flavor: Flavor, meta: &'a meta::MetaMap, gvks: BTreeMap<MsgId, Vec<Value>>) -> Self {
        Self {
            flavor,
            meta,
            gvks,
            out: BTreeMap::new(),
            queue: Vec::new(),
            seen: BTreeSet::new(),
        }
    }

    /// The dialect.
    pub const fn flavor(&self) -> Flavor {
        self.flavor
    }

    /// A reference to generated message `id` (queued for emission).
    pub fn reference_msg(&mut self, id: MsgId) -> Value {
        let Some(name) = tables::definition_name(id) else {
            return json!({ "type": "object" });
        };
        if self.seen.insert(id) {
            self.queue.push(id);
        }
        self.flavor.reference(&name)
    }

    /// A reference to a well-known named definition ([`TIME`], ...).
    pub fn reference_named(&mut self, name: &str) -> Value {
        if !self.out.contains_key(name) {
            if let Some(v) = special(name, self.flavor) {
                self.out.insert(name.to_owned(), v);
            }
        }
        self.flavor.reference(name)
    }

    /// Inserts a pre-built definition (CRD-style structural schemas).
    pub fn insert(&mut self, name: String, v: Value) {
        self.out.insert(name, v);
    }

    /// Queues every message carrying a served GVK.
    pub fn queue_kinds(&mut self) {
        let ids: Vec<MsgId> = self.gvks.keys().copied().collect();
        for id in ids {
            drop(self.reference_msg(id));
        }
    }

    /// Emits every queued message (transitively) and returns the map.
    pub fn finish(mut self) -> BTreeMap<String, Value> {
        while let Some(id) = self.queue.pop() {
            if let Some(name) = tables::definition_name(id) {
                let v = self.message_schema(id);
                self.out.insert(name, v);
            }
        }
        self.out
    }

    fn message_schema(&mut self, id: MsgId) -> Value {
        let dm = tables::definition_name(id).and_then(|n| meta::definition(self.meta, &n));
        // Polymorphic apiextensions/v1 JSON union types (`JSONSchemaPropsOrArray`,
        // `JSONSchemaPropsOrBool`, `JSONSchemaPropsOrStringArray`) have custom
        // JSON marshaling and publish untyped schemas in upstream Kubernetes
        // OpenAPI v2/v3 (no `type` and no Go wrapper `properties`).
        if tables::group_of(id).is_some_and(|g| g.message_flag(id, MSG_JSON_UNION_MASK)) {
            let mut m = Map::new();
            if let Some(d) = dm.and_then(meta::DefMeta::description) {
                m.insert("description".to_owned(), Value::from(d));
            }
            return Value::Object(m);
        }
        let mut props = Map::new();
        let mut required = Vec::new();
        self.collect(id, &mut props, &mut required, 0);
        let mut m = Map::new();
        if let Some(dm) = dm {
            // Upstream's explicit list is authoritative.
            required = dm
                .required()
                .filter(|r| props.contains_key(*r))
                .map(Value::from)
                .collect();
            for (name, s) in &mut props {
                annotate(s, dm, name, self.flavor);
            }
            if let Some(d) = dm.description() {
                m.insert("description".to_owned(), Value::from(d));
            }
        }
        if self.flavor == Flavor::V3 {
            props.values_mut().for_each(wrap_ref);
        }
        if !props.is_empty() {
            m.insert("properties".to_owned(), Value::Object(props));
        }
        if !required.is_empty() {
            m.insert("required".to_owned(), Value::Array(required));
        }
        m.insert("type".to_owned(), Value::from("object"));
        if let Some(g) = self.gvks.get(&id) {
            m.insert(
                "x-kubernetes-group-version-kind".to_owned(),
                Value::Array(g.clone()),
            );
        }
        if let Some(g) = tables::group_of(id) {
            if g.message_flag(id, MSG_STRUCT_ATOMIC) {
                m.insert("x-kubernetes-map-type".to_owned(), Value::from("atomic"));
            } else if g.message_flag(id, MSG_STRUCT_GRANULAR) {
                m.insert("x-kubernetes-map-type".to_owned(), Value::from("granular"));
            }
        }
        Value::Object(m)
    }

    fn collect(
        &mut self,
        id: MsgId,
        props: &mut Map<String, Value>,
        required: &mut Vec<Value>,
        depth: u8,
    ) {
        let Some(g) = tables::group_of(id) else {
            return;
        };
        let Some(sc) = g.schema(id) else {
            return;
        };
        if depth > 8 {
            return;
        }
        for (i, f) in sc.fields.iter().enumerate() {
            let Ok(idx) = u8::try_from(i) else {
                break;
            };
            if f.has(INLINE) {
                if f.kind() == Kind::Msg {
                    self.collect(f.msg, props, required, depth + 1);
                }
                continue;
            }
            let Some(name) = sc.json_name(i).filter(|n| !n.is_empty()) else {
                continue;
            };
            let s = self.field_schema(g, id, idx, *f);
            props.insert(name.to_owned(), s);
            if is_required(*f) {
                required.push(Value::from(name));
            }
        }
    }

    fn base_schema(&mut self, f: FieldDesc) -> Value {
        match f.kind() {
            Kind::Bool => json!({ "type": "boolean" }),
            Kind::I32 | Kind::U32 => json!({ "format": "int32", "type": "integer" }),
            Kind::I64 | Kind::U64 => json!({ "format": "int64", "type": "integer" }),
            Kind::F64 => json!({ "format": "double", "type": "number" }),
            Kind::Str | Kind::Duration => json!({ "type": "string" }),
            Kind::Bytes => json!({ "format": "byte", "type": "string" }),
            Kind::Time => self.reference_named(TIME),
            Kind::MicroTime => self.reference_named(MICRO_TIME),
            Kind::Quantity => self.reference_named(QUANTITY),
            Kind::IntOrString => self.reference_named(INT_OR_STRING),
            Kind::FieldsV1 => self.reference_named(FIELDS_V1),
            Kind::RawExtension => self.reference_named(RAW_EXTENSION),
            Kind::Json => self.reference_named(JSON),
            Kind::Any => json!({ "type": "object" }),
            Kind::Msg => self.reference_msg(f.msg),
        }
    }

    fn field_schema(&mut self, g: &SchemaGroup, msg: MsgId, idx: u8, f: FieldDesc) -> Value {
        let base = self.base_schema(f);
        let mut s = match f.shape() {
            Shape::Value | Shape::Opt => base,
            Shape::List => json!({ "items": base, "type": "array" }),
            Shape::Map => json!({ "additionalProperties": base, "type": "object" }),
            Shape::MapList => json!({
                "additionalProperties": { "items": base, "type": "array" },
                "type": "object"
            }),
        };
        if let (Some(m), Value::Object(obj)) = (g.smp(msg, idx), &mut s) {
            extensions(obj, g, m);
        }
        s
    }
}

/// Whether `v` is a JSON zero value (`""`, `0`, `false`, `{}`, `[]`, `null`).
fn is_zero(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f.abs() < f64::EPSILON),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

/// Sets `enum` on a scalar (`"type"`-carrying, non-`$ref`) schema.
fn set_enum(obj: &mut Map<String, Value>, values: Option<&Value>) {
    if let Some(v) = values {
        if obj.contains_key("type") && !obj.contains_key("$ref") {
            obj.insert("enum".to_owned(), v.clone());
        }
    }
}

/// Adds upstream's `description` / `default` / `enum` of property `name` to
/// its (not yet `allOf`-wrapped) schema `s`.
fn annotate(s: &mut Value, dm: meta::DefMeta<'_>, name: &str, flavor: Flavor) {
    let Value::Object(obj) = s else {
        return;
    };
    // openapi-gen `Enum:` (pkg/generated/openapi/zz_generated.openapi.go,
    // e.g. ServiceSpec.type), published in v2 and v3 alike.
    let enums = dm.enums(name);
    set_enum(obj, enums.value);
    for (key, values) in [
        ("items", enums.items),
        ("additionalProperties", enums.map_values),
    ] {
        if let Some(Value::Object(sub)) = obj.get_mut(key) {
            set_enum(sub, values);
        }
    }
    let (desc, default) = dm.property(name);
    if let Some(d) = desc {
        obj.insert("description".to_owned(), Value::from(d));
    }
    let Some(v) = default else {
        return;
    };
    let keep = match flavor {
        Flavor::V3 => true,
        Flavor::V2 => !obj.contains_key("$ref") && !is_zero(v),
    };
    if keep {
        obj.insert("default".to_owned(), v.clone());
    }
}

/// `openapi-gen`: required unless `+optional` or `omitempty` / `omitzero`.
const fn is_required(f: FieldDesc) -> bool {
    !f.has(OPTIONAL) && !f.has(OMIT_EMPTY) && !f.has(OMIT_ZERO) && !matches!(f.shape(), Shape::Opt)
}

fn extensions(obj: &mut Map<String, Value>, g: &SchemaGroup, m: &SmpMeta) {
    let mut strategy: Vec<&str> = Vec::new();
    if m.strategy & PATCH_MERGE != 0 {
        strategy.push("merge");
    }
    if m.strategy & PATCH_RETAIN_KEYS != 0 {
        strategy.push("retainKeys");
    }
    if m.strategy & PATCH_REPLACE != 0 {
        strategy.push("replace");
    }
    if !strategy.is_empty() {
        obj.insert(
            "x-kubernetes-patch-strategy".to_owned(),
            Value::from(strategy.join(",")),
        );
    }
    if let Some(k) = g.name(m.merge_key).filter(|k| !k.is_empty()) {
        obj.insert("x-kubernetes-patch-merge-key".to_owned(), Value::from(k));
    }
    let list_type = match m.list_type {
        ListType::Unset => None,
        ListType::Atomic => Some("atomic"),
        ListType::Set => Some("set"),
        ListType::Map => Some("map"),
    };
    if let Some(t) = list_type {
        obj.insert("x-kubernetes-list-type".to_owned(), Value::from(t));
    }
    if m.list_type == ListType::Map {
        let keys: Vec<Value> = g.list_map_keys(m).map(Value::from).collect();
        if !keys.is_empty() {
            obj.insert("x-kubernetes-list-map-keys".to_owned(), Value::Array(keys));
        }
    }
    let map_type = match m.map_type {
        MapType::Unset => None,
        MapType::Atomic => Some("atomic"),
        MapType::Granular => Some("granular"),
    };
    if let Some(t) = map_type {
        obj.insert("x-kubernetes-map-type".to_owned(), Value::from(t));
    }
}

/// v3: `{"$ref": r, ...siblings}` → `{"allOf": [{"$ref": r}], ...siblings}`.
fn wrap_ref(s: &mut Value) {
    let Value::Object(obj) = s else {
        return;
    };
    if obj.len() < 2 {
        return;
    }
    if let Some(r) = obj.remove("$ref") {
        let mut one = Map::new();
        one.insert("$ref".to_owned(), r);
        obj.insert("allOf".to_owned(), Value::Array(vec![Value::Object(one)]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pod_definitions() {
        let mut gvks = BTreeMap::new();
        gvks.insert(rk_api_core::Pod::MSG, vec![gvk_value("", "v1", "Pod")]);
        let meta_defs = meta::load();
        let mut d = Definitions::new(Flavor::V2, &meta_defs, gvks);
        d.queue_kinds();
        let defs = d.finish();
        let pod = &defs["io.k8s.api.core.v1.Pod"];
        assert_eq!(pod["type"], "object");
        assert_eq!(pod["x-kubernetes-group-version-kind"][0]["kind"], "Pod");
        assert_eq!(
            pod["properties"]["metadata"]["$ref"],
            "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta"
        );
        assert_eq!(pod["properties"]["apiVersion"]["type"], "string");
        let spec = &defs["io.k8s.api.core.v1.PodSpec"];
        let containers = &spec["properties"]["containers"];
        assert_eq!(containers["type"], "array");
        assert_eq!(containers["x-kubernetes-patch-strategy"], "merge");
        assert_eq!(containers["x-kubernetes-patch-merge-key"], "name");
        assert!(
            spec["required"]
                .as_array()
                .unwrap()
                .contains(&Value::from("containers"))
        );
        let c = &defs["io.k8s.api.core.v1.Container"];
        assert_eq!(c["required"], json!(["name"]));
        // Upstream descriptions / non-zero defaults; no default on a $ref
        // and no zero default in v2.
        let proto = &defs["io.k8s.api.core.v1.ContainerPort"]["properties"]["protocol"];
        assert_eq!(proto["default"], "TCP");
        assert!(proto["description"].as_str().unwrap().contains("TCP"));
        assert!(pod["description"].as_str().unwrap().starts_with("Pod is"));
        assert_eq!(
            pod["properties"]["spec"]["$ref"],
            "#/definitions/io.k8s.api.core.v1.PodSpec"
        );
        assert!(pod["properties"]["spec"].get("default").is_none());
        assert!(pod["properties"]["spec"]["description"].is_string());
        assert_eq!(defs[TIME]["format"], "date-time");
        assert!(defs.contains_key(QUANTITY));
        let ports = &c["properties"]["ports"];
        assert_eq!(ports["x-kubernetes-list-type"], "map");
        assert_eq!(
            ports["x-kubernetes-list-map-keys"],
            json!(["containerPort", "protocol"])
        );
    }

    #[test]
    fn v3_wraps_refs_with_siblings() {
        let mut gvks = BTreeMap::new();
        gvks.insert(
            rk_api_apps::Deployment::MSG,
            vec![gvk_value("apps", "v1", "Deployment")],
        );
        let meta_defs = meta::load();
        let mut d = Definitions::new(Flavor::V3, &meta_defs, gvks);
        d.queue_kinds();
        let defs = d.finish();
        let spec = &defs["io.k8s.api.apps.v1.DeploymentSpec"];
        let strategy = &spec["properties"]["strategy"];
        assert_eq!(
            strategy["allOf"][0]["$ref"],
            "#/components/schemas/io.k8s.api.apps.v1.DeploymentStrategy"
        );
        assert_eq!(strategy["x-kubernetes-patch-strategy"], "retainKeys");
        assert_eq!(defs[QUANTITY]["oneOf"][1]["type"], "number");
        // Descriptions / defaults sit beside the allOf-wrapped $ref.
        let d = &defs["io.k8s.api.apps.v1.Deployment"]["properties"]["spec"];
        assert_eq!(
            d["allOf"][0]["$ref"],
            "#/components/schemas/io.k8s.api.apps.v1.DeploymentSpec"
        );
        assert_eq!(d["default"], json!({}));
        assert!(d["description"].is_string());
        assert!(d.get("$ref").is_none());
    }

    /// Every built-in definition of every served group-version, generated in
    /// `flavor`.
    fn all_definitions(flavor: Flavor) -> BTreeMap<String, Value> {
        let mut gvks = BTreeMap::new();
        for g in &tables::GROUPS {
            for k in g.kinds() {
                let name = g.name(k.kind).unwrap_or("");
                gvks.insert(k.msg, vec![gvk_value(g.group, g.version, name)]);
            }
        }
        let meta_defs = meta::load();
        let mut d = Definitions::new(flavor, &meta_defs, gvks);
        d.queue_kinds();
        d.finish()
    }

    /// DO5 / EK5: every upstream `+enum` (openapi-gen `Enum:`) of every
    /// generated definition is published, in v2 and v3, on the property,
    /// its items or its map values, beside the full "Possible enum values"
    /// description (`kubectl explain` prints both).
    #[test]
    fn enums_match_pinned_upstream() {
        let meta_defs = meta::load();
        for flavor in [Flavor::V2, Flavor::V3] {
            let defs = all_definitions(flavor);
            let mut core = 0usize;
            for (name, d) in &defs {
                let Some(dm) = meta::definition(&meta_defs, name) else {
                    continue;
                };
                for p in dm.property_names() {
                    let e = dm.enums(p);
                    let s = &d["properties"][p];
                    let mut n = 0;
                    if let Some(want) = e.value {
                        assert_eq!(&s["enum"], want, "{name}.{p} ({flavor:?})");
                        let desc = s["description"].as_str().unwrap_or("");
                        assert!(
                            desc.contains("\n\nPossible enum values:\n"),
                            "{name}.{p} ({flavor:?}): {desc}"
                        );
                        n += 1;
                    } else {
                        assert!(s.get("enum").is_none(), "{name}.{p} ({flavor:?})");
                    }
                    if let Some(want) = e.items {
                        assert_eq!(&s["items"]["enum"], want, "{name}.{p}[] ({flavor:?})");
                        n += 1;
                    }
                    if let Some(want) = e.map_values {
                        assert_eq!(
                            &s["additionalProperties"]["enum"], want,
                            "{name}.{p}{{}} ({flavor:?})"
                        );
                        n += 1;
                    }
                    if name.starts_with("io.k8s.api.core.v1.") {
                        core += n;
                    }
                }
            }
            // `Enum:` lists of the core/v1 schemas served at /openapi/v3/api/v1
            // in v1.38.0's `zz_generated.openapi.go`.
            assert_eq!(core, 61, "{flavor:?}");
            let st = &defs["io.k8s.api.apps.v1.DeploymentStrategy"]["properties"]["type"];
            assert_eq!(st["enum"], json!(["Recreate", "RollingUpdate"]));
            assert!(
                st["description"]
                    .as_str()
                    .unwrap()
                    .ends_with("using rolling update i.e gradually scale down the old ReplicaSets and scale up the new one.")
            );
            let am =
                &defs["io.k8s.api.core.v1.PersistentVolumeClaimSpec"]["properties"]["accessModes"];
            assert_eq!(
                am["items"]["enum"],
                json!([
                    "ReadOnlyMany",
                    "ReadWriteMany",
                    "ReadWriteOnce",
                    "ReadWriteOncePod"
                ])
            );
            assert!(am.get("enum").is_none());
        }
    }

    /// DO6: authentication / authorization / certificates (and the root
    /// discovery meta/v1 types) carry upstream's descriptions, defaults and
    /// `required`.
    #[test]
    fn auth_and_certificates_described_like_upstream() {
        for flavor in [Flavor::V2, Flavor::V3] {
            let defs = all_definitions(flavor);
            let csr = &defs["io.k8s.api.certificates.v1.CertificateSigningRequest"];
            assert!(
                csr["description"]
                    .as_str()
                    .unwrap()
                    .starts_with("CertificateSigningRequest objects provide a mechanism")
            );
            assert!(csr["properties"]["spec"]["description"].is_string());
            assert_eq!(
                defs["io.k8s.api.authentication.v1.TokenReviewSpec"]["required"],
                json!(["token"])
            );
            let sar = &defs["io.k8s.api.authorization.v1.SubjectAccessReviewStatus"];
            // `+optional` since v1.38.
            assert!(sar.get("required").is_none(), "{sar}");
            if flavor == Flavor::V3 {
                assert_eq!(sar["properties"]["allowed"]["default"], json!(false));
            }
            for name in [
                "io.k8s.api.authentication.v1.TokenReview",
                "io.k8s.api.authorization.v1.SubjectAccessReview",
                "io.k8s.api.authorization.v1.SelfSubjectRulesReview",
                "io.k8s.api.certificates.v1.CertificateSigningRequestSpec",
            ] {
                let d = &defs[name];
                assert!(d["description"].is_string(), "{name} ({flavor:?})");
                for (p, s) in d["properties"].as_object().unwrap() {
                    if p != "apiVersion" && p != "kind" && p != "metadata" {
                        assert!(s["description"].is_string(), "{name}.{p} ({flavor:?})");
                    }
                }
            }
        }
    }

    /// The pinned upstream (Kubernetes 1.37.3) `required` lists, exactly.
    #[test]
    fn required_lists_match_pinned_upstream() {
        let meta_defs = meta::load();
        for flavor in [Flavor::V2, Flavor::V3] {
            let defs = all_definitions(flavor);
            for (name, want) in [
                ("io.k8s.api.apps.v1.Deployment", json!(["spec"])),
                (
                    "io.k8s.api.apps.v1.DeploymentSpec",
                    json!(["selector", "template"]),
                ),
                (
                    "io.k8s.api.apps.v1.StatefulSetSpec",
                    json!(["selector", "template"]),
                ),
                (
                    "io.k8s.api.apps.v1.DaemonSetSpec",
                    json!(["selector", "template"]),
                ),
                ("io.k8s.api.core.v1.PodSpec", json!(["containers"])),
                ("io.k8s.api.core.v1.Container", json!(["name"])),
                ("io.k8s.api.core.v1.ContainerPort", json!(["containerPort"])),
                ("io.k8s.api.core.v1.ServicePort", json!(["port"])),
                ("io.k8s.api.core.v1.Volume", json!(["name"])),
                ("io.k8s.api.core.v1.EnvVar", json!(["name"])),
                (
                    "io.k8s.apimachinery.pkg.apis.meta.v1.OwnerReference",
                    json!(["apiVersion", "kind", "name", "uid"]),
                ),
            ] {
                let have = defs[name].get("required").cloned().unwrap_or(json!([]));
                let upstream: Vec<&str> = meta::definition(&meta_defs, name)
                    .unwrap()
                    .required()
                    .collect();
                assert_eq!(have, json!(upstream), "{name} ({flavor:?}) vs upstream");
                assert_eq!(have, want, "{name} ({flavor:?})");
            }
            assert!(defs["io.k8s.api.core.v1.Pod"].get("required").is_none());
            // Every generated definition upstream defines: its required
            // names all exist as properties (none silently dropped), and
            // the definition is described.
            for (name, d) in &defs {
                let Some(dm) = meta::definition(&meta_defs, name) else {
                    continue;
                };
                let props = d.get("properties").and_then(Value::as_object);
                for r in dm.required() {
                    assert!(props.is_some_and(|p| p.contains_key(r)), "{name}.{r}");
                }
                if dm.description().is_some() {
                    assert!(d["description"].is_string(), "{name}");
                }
            }
        }
    }

    /// `apiextensions.k8s.io/v1` polymorphic JSON union types and `JSON` must
    /// publish untyped schemas (no `"type"`, no Go wrapper `"properties"`),
    /// matching upstream Kubernetes v1.37 so `kubectl apply` validates CRDs
    /// using `items`, `additionalProperties`, `enum`, `default`, and
    /// `dependencies`.
    #[test]
    fn apiextensions_json_unions_and_json_are_untyped_like_upstream() {
        for flavor in [Flavor::V2, Flavor::V3] {
            let defs = all_definitions(flavor);
            for name in [
                JSON,
                "io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1.JSONSchemaPropsOrArray",
                "io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1.JSONSchemaPropsOrBool",
                "io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1.JSONSchemaPropsOrStringArray",
            ] {
                let d = &defs[name];
                assert!(d.is_object(), "{name} missing ({flavor:?})");
                assert!(
                    d.get("type").is_none(),
                    "{name} must be untyped ({flavor:?}): {d}"
                );
                assert!(
                    d.get("properties").is_none(),
                    "{name} must not expose Go wrapper fields ({flavor:?}): {d}"
                );
                assert!(
                    d["description"].is_string(),
                    "{name} must carry description ({flavor:?}): {d}"
                );
            }
            let props = &defs["io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1.JSONSchemaProps"]
                ["properties"];
            let prefix = flavor.ref_prefix();
            assert_eq!(
                props["enum"]["items"]["$ref"],
                json!(format!("{prefix}{JSON}")),
                "JSONSchemaProps.enum.items ({flavor:?})"
            );
            let default_ref = match flavor {
                Flavor::V2 => &props["default"]["$ref"],
                Flavor::V3 => &props["default"]["allOf"][0]["$ref"],
            };
            assert_eq!(
                default_ref,
                &json!(format!("{prefix}{JSON}")),
                "JSONSchemaProps.default ({flavor:?})"
            );
        }
    }
}
