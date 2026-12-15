//! Upstream structural pruning, ported literally from apiextensions-apiserver
//! v0.37.3 `pkg/apiserver/schema/pruning/algorithm.go` (F-320 audit2 R6-1).
//!
//! The algorithm is two mutually recursive functions over a value and a
//! (possibly nil) structural schema:
//!
//! - `prune(x, s)` (`algorithm.go:57-113`): a node with
//!   `x-kubernetes-preserve-unknown-fields` switches to `skipPrune`
//!   (`:58-60`). An object under a nil schema loses every key (`:69-75`).
//!   Otherwise each key keeps its untouched value when it is
//!   `apiVersion` / `kind` / `metadata` of an embedded resource or the
//!   resource root (`:77-79`). A declared property recurses into its schema
//!   (`:80-84`), any other key recurses into `additionalProperties`
//!   (`:85-88`), and a key with neither is deleted (`:89-94`). For a boolean
//!   `additionalProperties` that child schema is NIL (`schema/convert.go:97-106`:
//!   `StructuralOrBool{Bool: ..}` without a `Structural`), so the key stays but
//!   every object nested in its value is emptied, for `true` as for `false`.
//!   An array recurses into `items`, or into nil without one (`:96-109`).
//! - `skipPrune(x, s)` (`algorithm.go:115-149`): a nil schema keeps the value
//!   (`:116-118`); an object recurses like `prune` into declared properties
//!   and `additionalProperties` but KEEPS every other key (`:125-139`); an
//!   array recurses into its `items` IN SKIP MODE (`:140-145`), so the
//!   elements of a preserving array keep their undeclared keys while their
//!   declared children are pruned normally.
//!
//! The recursion is expressed as one transition function per step,
//! [`field_state`] and [`item_state`], over [`PruneState`]. Every pruning in
//! RustKube goes through them: the fused decode of a request body or a stored
//! object ([`CompiledSchema::decode_and_prune`]), the in-memory
//! [`CompiledSchema::prune_doc`] (reads, conversions), upstream
//! `PruneDefaults` when a schema is served ([`CompiledSchema::prune_defaults`])
//! or compared with the old object (`schemaHasUnprunedDefaults`), and the
//! `requirePrunedDefaults` check of default admission.
//!
//! F-320 audit2 R7-1: these upstream transitions apply to CRD defaults and to
//! request bodies ([`PruneMode::Request`]). Bytes that are already persisted
//! are never pruned harder than rc16 pruned them ([`PruneMode::Stored`]): rc16
//! kept the whole value of an `additionalProperties: true` key, and of an
//! `additionalProperties: false` key under preserve-unknown-fields, where
//! upstream prunes it against a nil schema. A write keeps such a stored
//! value while the request leaves it unchanged
//! ([`CompiledSchema::ratchet_stored`]). Objects that upstream stored (a K3s
//! import) were already pruned upstream's way, so they read the same in
//! both modes.

use rk_dyndoc::{DynDoc, DynNode, NodeId};

use crate::compile::{AdditionalPropsCompiled, CompiledSchema, SchemaNodeId};
use crate::error::{SchemaError, SchemaErrorKind, schema_err};

/// Maximum in-memory pruning nesting depth.
const MAX_PRUNE_DEPTH: usize = 128;

/// Which pruning a value gets (F-320 audit2 R7-1).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum PruneMode {
    /// Upstream `pruning.Prune`: CRD defaults and request bodies.
    #[default]
    Request,
    /// Already persisted bytes (reads, conversions, subresource splices):
    /// the value of a key that upstream prunes against the nil schema of a
    /// boolean `additionalProperties` is kept whole, as rc16 kept it, when
    /// that is `true`, or `false` under preserve-unknown-fields.
    Stored,
}

/// The arguments of the upstream recursion at one value.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum PruneState {
    /// `prune(x, s)` for the schema node `node`, or `skipPrune(x, s)` when
    /// `skip` (entered from a preserving array, `algorithm.go:143`); a node
    /// that preserves unknown fields is always in skip mode
    /// (`algorithm.go:58-60`). `is_root`: `PruneWithOptions`'s
    /// `isResourceRoot`, which marks the node embedded (`algorithm.go:30-39`).
    Schema {
        node: SchemaNodeId,
        is_root: bool,
        skip: bool,
    },
    /// `prune(x, nil)`: objects lose every key, arrays recurse with nil
    /// (`algorithm.go:69-75,97-103`). `quiet`: reached through
    /// `additionalProperties: false`, whose key validation then refuses, so
    /// the keys removed below it are not reported as unknown fields.
    Nil { quiet: bool },
    /// `skipPrune(x, nil)` (`algorithm.go:116-118`), or an embedded
    /// resource's `apiVersion` / `kind` / `metadata` (`algorithm.go:77-79`):
    /// the value is kept as it is.
    Keep,
}

impl PruneState {
    /// The state of the value of a document pruned against `node`.
    pub(crate) const fn at(node: SchemaNodeId, is_root: bool) -> Self {
        Self::Schema {
            node,
            is_root,
            skip: false,
        }
    }
}

const fn is_meta_field(key: &str) -> bool {
    matches!(key.as_bytes(), b"apiVersion" | b"kind" | b"metadata")
}

/// The state of the value under object key `key`, or `None` when the key is
/// deleted (`algorithm.go:68-95` for `prune`, `:125-139` for `skipPrune`).
/// [`PruneMode::Stored`] keeps a boolean `additionalProperties` value whole
/// where [`PruneMode::Request`] prunes it against nil.
pub(crate) fn field_state(
    schema: &CompiledSchema,
    state: PruneState,
    key: &str,
    mode: PruneMode,
) -> Option<PruneState> {
    let (node, is_root, skip) = match state {
        PruneState::Keep => return Some(PruneState::Keep),
        PruneState::Nil { .. } => return None,
        PruneState::Schema {
            node,
            is_root,
            skip,
        } => (node, is_root, skip),
    };
    let sn = schema.node(node)?;
    let skip = skip || sn.preserve_unknown_fields();
    if (is_root || sn.is_embedded_resource()) && is_meta_field(key) {
        return Some(PruneState::Keep);
    }
    if let Some(child) = schema.property(node, key) {
        return Some(PruneState::at(child, false));
    }
    match sn.additional_props {
        AdditionalPropsCompiled::Schema(child) => Some(PruneState::at(child, false)),
        AdditionalPropsCompiled::AllowedAny if mode == PruneMode::Stored => Some(PruneState::Keep),
        AdditionalPropsCompiled::AllowedAny => Some(PruneState::Nil { quiet: false }),
        AdditionalPropsCompiled::Forbidden if skip && mode == PruneMode::Stored => {
            Some(PruneState::Keep)
        }
        AdditionalPropsCompiled::Forbidden => Some(PruneState::Nil { quiet: true }),
        AdditionalPropsCompiled::None => skip.then_some(PruneState::Keep),
    }
}

/// The state of every element of an array (`algorithm.go:96-109` for
/// `prune`, `:140-145` for `skipPrune`).
pub(crate) fn item_state(schema: &CompiledSchema, state: PruneState) -> PruneState {
    let (node, skip) = match state {
        PruneState::Keep | PruneState::Nil { .. } => return state,
        PruneState::Schema { node, skip, .. } => (node, skip),
    };
    let Some(sn) = schema.node(node) else {
        return PruneState::Nil { quiet: false };
    };
    match (skip || sn.preserve_unknown_fields(), sn.items) {
        (true, Some(items)) => PruneState::Schema {
            node: items,
            is_root: false,
            skip: true,
        },
        (true, None) => PruneState::Keep,
        (false, Some(items)) => PruneState::at(items, false),
        (false, None) => PruneState::Nil { quiet: false },
    }
}

impl CompiledSchema {
    /// Prunes unknown fields from an already-parsed [`DynDoc`] in memory, returning a
    /// freshly compacted pruned [`DynDoc`].
    ///
    /// Returns an explicit [`SchemaError`] if nesting depth exceeds the runtime safety bound
    /// or arena operations fail.
    pub fn prune_doc(&self, src: &DynDoc) -> Result<DynDoc, SchemaError> {
        self.prune_doc_at(self.root(), self.crd_root, src)
    }

    /// [`Self::prune_doc`] for already persisted bytes ([`PruneMode::Stored`],
    /// F-320 audit2 R7-1): never prunes harder than rc16 did.
    ///
    /// # Errors
    /// Nesting deeper than the safety bound, or an arena failure.
    pub fn prune_stored(&self, src: &DynDoc) -> Result<DynDoc, SchemaError> {
        self.prune_doc_in(self.root(), self.crd_root, src, PruneMode::Stored)
    }

    /// Whether [`PruneMode::Stored`] can keep anything [`PruneMode::Request`]
    /// removes: some node has a boolean `additionalProperties`.
    #[must_use]
    pub fn has_stored_relaxation(&self) -> bool {
        self.nodes.iter().any(|n| {
            matches!(
                n.additional_props,
                AdditionalPropsCompiled::AllowedAny | AdditionalPropsCompiled::Forbidden
            )
        })
    }

    /// Upstream `pruning.Prune(src, s, isResourceRoot)` for the schema node
    /// `schema_id`, on a copy.
    ///
    /// # Errors
    /// Nesting deeper than the safety bound, or an arena failure.
    pub fn prune_value(
        &self,
        schema_id: SchemaNodeId,
        is_root: bool,
        src: &DynDoc,
    ) -> Result<DynDoc, SchemaError> {
        self.prune_doc_at(schema_id, is_root, src)
    }

    pub(crate) fn prune_doc_at(
        &self,
        schema_id: SchemaNodeId,
        is_root: bool,
        src: &DynDoc,
    ) -> Result<DynDoc, SchemaError> {
        self.prune_doc_in(schema_id, is_root, src, PruneMode::Request)
    }

    fn prune_doc_in(
        &self,
        schema_id: SchemaNodeId,
        is_root: bool,
        src: &DynDoc,
        mode: PruneMode,
    ) -> Result<DynDoc, SchemaError> {
        let mut out = DynDoc::null();
        let state = PruneState::at(schema_id, is_root);
        let ctx = PruneCtx { schema: self, mode };
        let new_root = prune_node_into(ctx, src, src.root(), state, &mut out, 0)?;
        out.set_at_path("", new_root).map_err(|e| {
            schema_err(
                SchemaErrorKind::ArenaOverflow,
                "",
                format!("failed to re-root pruned document: {e}"),
            )
        })?;
        Ok(out.compact())
    }
}

/// The schema and mode of one in-memory pruning.
#[derive(Copy, Clone)]
struct PruneCtx<'s> {
    schema: &'s CompiledSchema,
    mode: PruneMode,
}

fn prune_node_into(
    ctx: PruneCtx<'_>,
    src: &DynDoc,
    src_id: NodeId,
    state: PruneState,
    dst: &mut DynDoc,
    depth: usize,
) -> Result<NodeId, SchemaError> {
    if depth > MAX_PRUNE_DEPTH {
        return Err(schema_err(
            SchemaErrorKind::DepthLimitExceeded,
            "",
            format!("pruning nesting depth exceeds limit {MAX_PRUNE_DEPTH}"),
        ));
    }
    if state == PruneState::Keep {
        return dst.clone_subtree_from(src, src_id).map_err(|e| {
            let kind = if e.kind() == rk_dyndoc::ErrorKind::DepthLimitExceeded {
                SchemaErrorKind::DepthLimitExceeded
            } else {
                SchemaErrorKind::ArenaOverflow
            };
            schema_err(kind, "", format!("failed to preserve subtree: {e}"))
        });
    }
    let Some(val) = src.get(src_id) else {
        return Err(schema_err(
            SchemaErrorKind::ArenaOverflow,
            "",
            "invalid NodeId during pruning",
        ));
    };
    let map_arena = |e: rk_dyndoc::Error| {
        schema_err(
            SchemaErrorKind::ArenaOverflow,
            "",
            format!("arena error during pruning: {e}"),
        )
    };
    match val.raw() {
        DynNode::Null => dst.alloc_null().map_err(map_arena),
        DynNode::Bool(b) => dst.alloc_bool(b).map_err(map_arena),
        DynNode::Int(i) => dst.alloc_int(i).map_err(map_arena),
        DynNode::Uint(u) => dst.alloc_uint(u).map_err(map_arena),
        DynNode::Float(f) => dst.alloc_float(f).map_err(map_arena),
        DynNode::String(_) => dst.alloc_str(val.as_str().unwrap_or("")).map_err(map_arena),
        DynNode::Array(_) => {
            let elem_state = item_state(ctx.schema, state);
            let mut elems = Vec::with_capacity(val.len());
            for elem in val.array_iter() {
                elems.push(prune_node_into(
                    ctx,
                    src,
                    elem.node_id(),
                    elem_state,
                    dst,
                    depth + 1,
                )?);
            }
            dst.alloc_array(&elems).map_err(map_arena)
        }
        DynNode::Object(_) => {
            let mut entries: Vec<(&str, NodeId)> = Vec::with_capacity(val.len());
            for (k, child) in val.object_entries() {
                if let Some(child_state) = field_state(ctx.schema, state, k, ctx.mode) {
                    let child_id =
                        prune_node_into(ctx, src, child.node_id(), child_state, dst, depth + 1)?;
                    entries.push((k, child_id));
                }
            }
            dst.alloc_object(&entries).map_err(map_arena)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pruned(schema: &str, body: &str) -> (String, String) {
        let s = CompiledSchema::from_json_str(schema).expect("compile");
        let in_memory = s
            .prune_doc(&DynDoc::parse_str(body).expect("body"))
            .expect("prune")
            .to_canonical_json();
        let decoded = s
            .decode_and_prune(body.as_bytes(), crate::FieldValidation::Ignore)
            .expect("decode")
            .doc
            .to_canonical_json();
        (in_memory, decoded)
    }

    /// F-320 audit2 R6-1: `skipPrune` recurses into the items of a
    /// preserving array in skip mode, and a boolean `additionalProperties`
    /// keeps its keys but prunes their nested objects against nil, in the
    /// fused decode and in memory alike.
    #[test]
    fn f320_r7_pruning_follows_upstream_skip_and_nil_schemas() {
        let schema = r#"{"type": "object", "properties": {"spec": {"type": "object", "properties": {
            "l": {"type": "array", "x-kubernetes-preserve-unknown-fields": true,
                  "items": {"type": "object", "properties": {"a": {"type": "object",
                            "properties": {"d": {"type": "string"}}}}}},
            "n": {"type": "array", "x-kubernetes-preserve-unknown-fields": true,
                  "items": {"type": "array", "items": {"type": "object"}}},
            "m": {"type": "object", "additionalProperties": true},
            "f": {"type": "object", "x-kubernetes-preserve-unknown-fields": true,
                  "additionalProperties": false},
            "t": {"type": "array", "items": {"type": "object", "properties": {"a": {"type": "string"}}}}
        }}}}"#;
        let body = r#"{"spec": {
            "l": [{"a": {"d": "x", "u": 1}, "b": {"c": 2}}, 3],
            "n": [[{"k": 1}]],
            "m": {"k": {"extra": 1}, "s": "v", "a": [{"z": 1}]},
            "f": {"k": {"extra": 1}},
            "t": [{"a": "1", "b": "2"}]
        }}"#;
        let want = r#"{"spec":{"f":{"k":{}},"l":[{"a":{"d":"x"},"b":{"c":2}},3],"m":{"a":[{}],"k":{},"s":"v"},"n":[[{"k":1}]],"t":[{"a":"1"}]}}"#;
        let (in_memory, decoded) = pruned(schema, body);
        assert_eq!(in_memory, want);
        assert_eq!(decoded, want);
    }
}
