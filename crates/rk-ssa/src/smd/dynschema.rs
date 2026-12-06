//! Structured-merge-diff schema of a CustomResourceDefinition version
//! (`apiextensions-apiserver` `pkg/controller/openapi/builder` +
//! `k8s.io/kube-openapi/pkg/schemaconv` over a structural schema), resolved
//! at CRD admit time into a flat node arena ([`DynSchema`]) the walkers read
//! through [`Ty::Dyn`](super::schema::Ty).
//!
//! Conversion rules (structural schema → SMD atoms):
//!
//! * `type: object` with `properties` is a struct (granular, or atomic under
//!   `x-kubernetes-map-type: atomic`); `x-kubernetes-preserve-unknown-fields`
//!   on it accepts undeclared members as deduced values;
//! * `type: object` with `additionalProperties` is a map (granular unless
//!   `x-kubernetes-map-type: atomic`);
//! * a free-form object (no `properties`, e.g. only
//!   `x-kubernetes-preserve-unknown-fields`) under
//!   `x-kubernetes-map-type: atomic` is an atomic map of deduced values;
//! * `type: array` is atomic unless `x-kubernetes-list-type` is `set` or
//!   `map` (keyed by `x-kubernetes-list-map-keys`) — structural CRD lists
//!   default to atomic, unlike generated built-in types;
//! * `x-kubernetes-int-or-string` is an untyped scalar; `string` / `integer`
//!   / `number` / `boolean` are scalars;
//! * an untyped (preserve-unknown-fields) node, an embedded resource's
//!   `metadata` and anything unrecognized are deduced (maps granular, lists
//!   atomic);
//! * the root also declares `apiVersion` / `kind` (strings) and `metadata`
//!   (the generated `ObjectMeta` struct).
//!
//! Associative-list key fields missing from an element fall back to the
//! element schema's `default` (structured-merge-diff v4.4+).

use std::collections::BTreeMap;

use rk_dyndoc::ParseLimits;

use super::schema::Scalar;
use super::value::Value;

/// Node index in a [`DynSchema`] (`0` = root).
pub(crate) type NodeIdx = u32;

/// List element relationship of a dynamic list.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum DynList {
    /// Replaced as a whole (the structural default).
    Atomic,
    /// `x-kubernetes-list-type: set`.
    Set,
    /// `x-kubernetes-list-type: map` keyed by these fields.
    Map(Vec<String>),
}

/// One resolved schema node.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum DynKind {
    /// Object with declared `properties`.
    Struct {
        fields: BTreeMap<String, NodeIdx>,
        atomic: bool,
        /// `x-kubernetes-preserve-unknown-fields`: undeclared members are
        /// deduced values instead of errors.
        open: bool,
    },
    /// Object with `additionalProperties` (string-keyed map).
    Map { elem: NodeIdx, atomic: bool },
    /// Array.
    List { elem: NodeIdx, rel: DynList },
    /// Scalar leaf.
    Scalar(Scalar),
    /// Deduced value (maps granular, lists atomic, scalars leaves).
    Deduced,
    /// The generated `meta/v1` `ObjectMeta` struct.
    ObjectMeta,
}

/// A node plus its OpenAPI `default` (associative-list key defaults).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DynNode {
    pub(crate) kind: DynKind,
    pub(crate) default: Option<Value>,
}

/// The compiled SMD schema of one custom resource version.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DynSchema {
    nodes: Vec<DynNode>,
}

/// Bound of schema nesting accepted by [`DynSchema`] construction.
const MAX_SCHEMA_DEPTH: usize = 256;

impl DynSchema {
    /// Converts the `openAPIV3Schema` of a custom resource version (JSON) into
    /// its SMD schema, adding the root `apiVersion` / `kind` / `metadata`.
    ///
    /// # Errors
    ///
    /// The schema is not valid JSON or nests deeper than 256 levels.
    pub fn for_custom_resource(openapi_v3_json: &[u8]) -> Result<Self, String> {
        let limits = ParseLimits {
            max_bytes: usize::MAX,
            max_depth: 1024,
            max_nodes: usize::MAX,
        };
        let schema = Value::from_json(openapi_v3_json, limits).map_err(|e| e.to_string())?;
        let mut s = Self { nodes: Vec::new() };
        let root = s.build(&schema, 0)?;
        let api_version = s.push(DynKind::Scalar(Scalar::Str), None);
        let kind = s.push(DynKind::Scalar(Scalar::Str), None);
        let meta = s.push(DynKind::ObjectMeta, None);
        // The root is always a granular struct.
        let (mut fields, open) = match s.nodes.get(root as usize).map(|n| &n.kind) {
            Some(DynKind::Struct { fields, open, .. }) => (fields.clone(), *open),
            Some(DynKind::Deduced) => (BTreeMap::new(), true),
            _ => (BTreeMap::new(), false),
        };
        fields.insert("apiVersion".to_owned(), api_version);
        fields.insert("kind".to_owned(), kind);
        fields.insert("metadata".to_owned(), meta);
        if let Some(n) = s.nodes.get_mut(root as usize) {
            n.kind = DynKind::Struct {
                fields,
                atomic: false,
                open,
            };
        }
        // Root is node 0 by construction (built first, depth-first).
        debug_assert_eq!(root, 0);
        Ok(s)
    }

    /// A fully deduced schema (no `openAPIV3Schema`): every member granular.
    #[must_use]
    pub fn deduced() -> Self {
        let mut s = Self { nodes: Vec::new() };
        s.push(
            DynKind::Struct {
                fields: BTreeMap::new(),
                atomic: false,
                open: true,
            },
            None,
        );
        let meta = s.push(DynKind::ObjectMeta, None);
        if let Some(DynNode {
            kind: DynKind::Struct { fields, .. },
            ..
        }) = s.nodes.first_mut()
        {
            fields.insert("metadata".to_owned(), meta);
        }
        s
    }

    /// Number of resolved nodes.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub(crate) fn node(&self, idx: NodeIdx) -> Option<&DynNode> {
        self.nodes.get(idx as usize)
    }

    fn push(&mut self, kind: DynKind, default: Option<Value>) -> NodeIdx {
        let idx = NodeIdx::try_from(self.nodes.len()).unwrap_or(NodeIdx::MAX);
        self.nodes.push(DynNode { kind, default });
        idx
    }

    fn build(&mut self, s: &Value, depth: usize) -> Result<NodeIdx, String> {
        if depth > MAX_SCHEMA_DEPTH {
            return Err("schema nests too deeply".to_owned());
        }
        // Reserve this node's slot first so the root is index 0.
        let idx = self.push(DynKind::Deduced, s.get("default").cloned());
        let flag = |k: &str| matches!(s.get(k), Some(Value::Bool(true)));
        let ty = s.get("type").and_then(Value::as_str).unwrap_or("");
        let kind = if flag("x-kubernetes-int-or-string") {
            DynKind::Scalar(Scalar::Untyped)
        } else {
            match ty {
                "string" => DynKind::Scalar(Scalar::Str),
                "integer" | "number" => DynKind::Scalar(Scalar::Numeric),
                "boolean" => DynKind::Scalar(Scalar::Bool),
                "array" => {
                    let elem = match s.get("items") {
                        Some(items @ Value::Map(_)) => self.build(items, depth + 1)?,
                        _ => self.push(DynKind::Deduced, None),
                    };
                    let rel = match s.get("x-kubernetes-list-type").and_then(Value::as_str) {
                        Some("set") => DynList::Set,
                        Some("map") => {
                            let keys = s
                                .get("x-kubernetes-list-map-keys")
                                .and_then(Value::as_list)
                                .unwrap_or(&[])
                                .iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect::<Vec<_>>();
                            if keys.is_empty() {
                                DynList::Atomic
                            } else {
                                DynList::Map(keys)
                            }
                        }
                        _ => DynList::Atomic,
                    };
                    DynKind::List { elem, rel }
                }
                "object" | "" => self.build_object(s, depth, ty.is_empty())?,
                _ => DynKind::Deduced,
            }
        };
        if let Some(n) = self.nodes.get_mut(idx as usize) {
            n.kind = kind;
        }
        Ok(idx)
    }

    fn build_object(&mut self, s: &Value, depth: usize, untyped: bool) -> Result<DynKind, String> {
        let flag = |k: &str| matches!(s.get(k), Some(Value::Bool(true)));
        let atomic = s.get("x-kubernetes-map-type").and_then(Value::as_str) == Some("atomic");
        let preserve = flag("x-kubernetes-preserve-unknown-fields");
        let embedded = flag("x-kubernetes-embedded-resource");
        let props = s.get("properties").and_then(Value::as_map);
        if let Some(Value::Map(_)) = s.get("additionalProperties") {
            if props.is_none_or(BTreeMap::is_empty) {
                let ap = s
                    .get("additionalProperties")
                    .cloned()
                    .unwrap_or(Value::Null);
                let elem = self.build(&ap, depth + 1)?;
                return Ok(DynKind::Map { elem, atomic });
            }
        }
        if props.is_none_or(BTreeMap::is_empty) && !embedded {
            if atomic {
                // `x-kubernetes-map-type: atomic` on a free-form object
                // (typically with `x-kubernetes-preserve-unknown-fields`):
                // owned and replaced as a whole, never split per key.
                let elem = self.push(DynKind::Deduced, None);
                return Ok(DynKind::Map { elem, atomic: true });
            }
            if untyped
                || preserve
                || matches!(s.get("additionalProperties"), Some(Value::Bool(true)))
            {
                return Ok(DynKind::Deduced);
            }
            // `type: object` without properties: an (empty) granular struct.
            return Ok(DynKind::Struct {
                fields: BTreeMap::new(),
                atomic,
                open: false,
            });
        }
        let mut fields = BTreeMap::new();
        if let Some(props) = props {
            for (name, ps) in props {
                let child = self.build(ps, depth + 1)?;
                fields.insert(name.clone(), child);
            }
        }
        if embedded {
            for f in ["apiVersion", "kind"] {
                if !fields.contains_key(f) {
                    let n = self.push(DynKind::Scalar(Scalar::Str), None);
                    fields.insert(f.to_owned(), n);
                }
            }
            if !fields.contains_key("metadata") {
                let n = self.push(DynKind::Deduced, None);
                fields.insert("metadata".to_owned(), n);
            }
        }
        Ok(DynKind::Struct {
            fields,
            atomic,
            open: preserve,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_free_form_map_stays_atomic() {
        let s = DynSchema::for_custom_resource(
            br#"{"type":"object","properties":{"spec":{"type":"object","properties":{
                "cfg":{"type":"object","x-kubernetes-map-type":"atomic",
                       "x-kubernetes-preserve-unknown-fields":true},
                "open":{"type":"object","x-kubernetes-preserve-unknown-fields":true}
            }}}}"#,
        )
        .unwrap();
        let fields_of = |idx: NodeIdx| match s.node(idx).map(|n| &n.kind) {
            Some(DynKind::Struct { fields, .. }) => fields.clone(),
            other => panic!("not a struct: {other:?}"),
        };
        let spec = fields_of(0)["spec"];
        let f = fields_of(spec);
        assert!(matches!(
            s.node(f["cfg"]).map(|n| &n.kind),
            Some(DynKind::Map { atomic: true, .. })
        ));
        assert!(matches!(
            s.node(f["open"]).map(|n| &n.kind),
            Some(DynKind::Deduced)
        ));
    }

    #[test]
    fn converts_structural_schema() {
        let s = DynSchema::for_custom_resource(
            br#"{"type":"object","properties":{
                "spec":{"type":"object","properties":{
                    "replicas":{"type":"integer"},
                    "port":{"x-kubernetes-int-or-string":true},
                    "tags":{"type":"array","items":{"type":"string"},"x-kubernetes-list-type":"set"},
                    "ports":{"type":"array","x-kubernetes-list-type":"map","x-kubernetes-list-map-keys":["name"],
                        "items":{"type":"object","properties":{"name":{"type":"string"},"proto":{"type":"string","default":"TCP"}}}},
                    "labels":{"type":"object","additionalProperties":{"type":"string"}},
                    "raw":{"x-kubernetes-preserve-unknown-fields":true}
                }}}}"#,
        )
        .unwrap();
        let Some(DynNode {
            kind: DynKind::Struct { fields, .. },
            ..
        }) = s.node(0)
        else {
            panic!("root must be a struct");
        };
        assert!(fields.contains_key("apiVersion"));
        assert!(fields.contains_key("metadata"));
        assert!(fields.contains_key("spec"));
        assert!(s.node_count() > 10);
        assert!(DynSchema::for_custom_resource(b"not json").is_err());
    }

    fn v(j: &str) -> Value {
        Value::from_json(j.as_bytes(), ParseLimits::default()).unwrap()
    }

    #[test]
    fn apply_merges_associative_lists_and_detects_conflicts() {
        use crate::registry::{BUILTIN_GROUPS, MessageDescriptor, Registry};
        use crate::smd::{FieldScope, Target, apply};
        use rk_api_meta::Time;
        let schema = DynSchema::for_custom_resource(
            br#"{"type":"object","properties":{
                "spec":{"type":"object","properties":{
                    "replicas":{"type":"integer"},
                    "ports":{"type":"array","x-kubernetes-list-type":"map","x-kubernetes-list-map-keys":["name"],
                        "items":{"type":"object","properties":{"name":{"type":"string"},"port":{"type":"integer"}}}},
                    "args":{"type":"array","items":{"type":"string"}}
                }},
                "status":{"type":"object","x-kubernetes-preserve-unknown-fields":true}}}"#,
        )
        .unwrap();
        let reg = Registry::with_dynamic(&BUILTIN_GROUPS, schema);
        let descriptor =
            MessageDescriptor::new(&crate::registry::BUILTIN, rk_api_meta::ObjectMeta::MSG)
                .unwrap();
        let target = |manager: &'static str| Target {
            descriptor,
            api_version: "ex.io/v1",
            kind: "Widget",
            manager,
            subresource: "",
            scope: FieldScope::Exclude(&["status"]),
            now: Time::from_unix_seconds(1_700_000_000),
            empty: None,
            registry: Some(&reg),
        };
        let live = v(r#"{}"#);
        let a = apply(
            &target("a"),
            &live,
            &[],
            &v(
                r#"{"apiVersion":"ex.io/v1","kind":"Widget","metadata":{"name":"w"},
                "spec":{"replicas":1,"ports":[{"name":"http","port":80}],"args":["x"]}}"#,
            ),
            false,
        )
        .unwrap();
        let mut live = a.object.clone();
        if let Some(m) = live.as_map_mut() {
            if let Some(Value::Map(md)) = m.get_mut("metadata") {
                md.insert("uid".to_owned(), Value::Str("u1".to_owned()));
            }
        }
        // A second manager adds another port: merged by key, no conflict.
        let b = apply(
            &target("b"),
            &live,
            &a.managed_fields,
            &v(
                r#"{"apiVersion":"ex.io/v1","kind":"Widget","metadata":{"name":"w"},
                "spec":{"ports":[{"name":"https","port":443}]}}"#,
            ),
            false,
        )
        .unwrap();
        let ports = b
            .object
            .get("spec")
            .and_then(|s| s.get("ports"))
            .and_then(Value::as_list)
            .unwrap();
        assert_eq!(ports.len(), 2);
        // Changing a field owned by `a` conflicts (409) unless forced.
        let err = apply(
            &target("b"),
            &b.object,
            &b.managed_fields,
            &v(
                r#"{"apiVersion":"ex.io/v1","kind":"Widget","metadata":{"name":"w"},
                "spec":{"replicas":3}}"#,
            ),
            false,
        )
        .unwrap_err();
        assert_eq!(err.code(), 409);
        // An undeclared spec field is rejected by the typed conversion.
        let err = apply(
            &target("c"),
            &b.object,
            &b.managed_fields,
            &v(
                r#"{"apiVersion":"ex.io/v1","kind":"Widget","metadata":{"name":"w"},
                "spec":{"bogus":1}}"#,
            ),
            false,
        )
        .unwrap_err();
        assert_eq!(err.code(), 500);
    }
}
