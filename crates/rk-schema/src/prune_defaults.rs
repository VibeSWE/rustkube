//! Upstream `PruneDefaults` (apiextensions-apiserver v0.37.3
//! `pkg/apiserver/schema/defaulting/prune.go`, `surroundingobject.go`) on the
//! compiled copy of a schema (F-320 audit2 R5-2).
//!
//! `customresource_handler.go:667-684` deep-copies every served structural
//! schema and prunes each `default` before any request is defaulted: the
//! default is wrapped in the object that surrounds it at its schema position
//! (`{"spec": {"p": x}}`, `[x]` for `items`, key `*` for
//! `additionalProperties`), the root and every embedded resource get their
//! `apiVersion` / `kind` / `metadata` coerced
//! (`objectmeta.Coerce(nil, obj, root, true, true)`), the whole object is
//! pruned against the root schema (`pruning.Prune(obj, root, true)`), and the
//! default is read back at its position (absent there: no default). A stored
//! CRD may carry defaults a create would refuse
//! (`validation.go:1781-1797` keeps unpruned ones on update), so without
//! this a missing property is filled with fields the schema never declared.
//!
//! The persisted CRD is never rewritten: only [`CompiledSchema::defaults`]
//! change.

use rk_dyndoc::{DynDoc, DynNode, NodeId};

use crate::compile::{AdditionalPropsCompiled, CompiledSchema, SchemaNodeId};
use crate::error::{SchemaError, SchemaErrorKind, schema_err};

/// Coerces one `metadata` value as upstream's `GetObjectMetaWithOptions`
/// (`DropMalformedFields: true`) + `SetObjectMeta` (+ removing a zero
/// `creationTimestamp`) do: `Some(coerced)`, or `None` to leave the value as
/// it is (upstream passes it through when it cannot be decoded).
pub type MetaCoercer<'a> = dyn FnMut(&DynDoc) -> Option<DynDoc> + 'a;

/// One step of a `SurroundingObjectFunc`.
#[derive(Clone, Debug)]
enum Around {
    /// `Child(k)`: `{k: x}`.
    Child(String),
    /// `Index()`: `[x]`.
    Index,
}

const MAX_DEPTH: usize = 128;

fn arena(e: &rk_dyndoc::Error) -> SchemaError {
    schema_err(
        SchemaErrorKind::ArenaOverflow,
        "",
        format!("failed to prune default value: {e}"),
    )
}

impl CompiledSchema {
    /// Upstream `PruneDefaults` on this compiled schema: every default is
    /// pruned and metadata-coerced in its own surrounding object, as the
    /// server does before serving. Returns whether any default changed.
    ///
    /// # Errors
    /// Upstream's: a default at the root that is not an object
    /// (`object root default value must be of object type`), or an arena
    /// failure. Upstream then refuses to serve the resource.
    pub fn prune_defaults(&mut self, meta: &mut MetaCoercer<'_>) -> Result<bool, SchemaError> {
        let mut sites = Vec::new();
        self.default_sites(self.root, &mut Vec::new(), &mut sites, 0);
        let mut changed = false;
        for (node, around) in sites {
            let Some(idx) = self.nodes.get(node.as_usize()).and_then(|n| n.default_idx) else {
                continue;
            };
            let Some(orig) = self.defaults.get(idx as usize) else {
                continue;
            };
            let pruned = self.prune_one_default(orig, &around, meta)?;
            let same = pruned
                .as_ref()
                .is_some_and(|p| p.subtree_eq(p.root(), orig, orig.root()));
            if same {
                continue;
            }
            changed = true;
            match pruned {
                Some(p) => {
                    if let Some(slot) = self.defaults.get_mut(idx as usize) {
                        *slot = p;
                    }
                }
                None => {
                    if let Some(n) = self.nodes.get_mut(node.as_usize()) {
                        n.default_idx = None;
                    }
                }
            }
        }
        Ok(changed)
    }

    /// The nodes with a default, each with its surrounding-object steps,
    /// visited like `pruneDefaults`: `additionalProperties`, `items`,
    /// `properties` (the structural schema; junctor branches carry no
    /// defaults upstream serves).
    fn default_sites(
        &self,
        node: SchemaNodeId,
        around: &mut Vec<Around>,
        out: &mut Vec<(SchemaNodeId, Vec<Around>)>,
        depth: usize,
    ) {
        let Some(sn) = self.node(node) else {
            return;
        };
        if depth > MAX_DEPTH {
            return;
        }
        if sn.default_idx.is_some() {
            out.push((node, around.clone()));
        }
        if let AdditionalPropsCompiled::Schema(add) = sn.additional_props {
            around.push(Around::Child("*".to_owned()));
            self.default_sites(add, around, out, depth + 1);
            around.pop();
        }
        if let Some(items) = sn.items {
            around.push(Around::Index);
            self.default_sites(items, around, out, depth + 1);
            around.pop();
        }
        for prop in self.prop_slice(sn.props) {
            around.push(Around::Child(self.str_by_idx(prop.name_idx).to_owned()));
            self.default_sites(prop.node, around, out, depth + 1);
            around.pop();
        }
    }

    /// `pruneDefaults` for one default: `None` when the default is gone from
    /// its position after pruning.
    fn prune_one_default(
        &self,
        orig: &DynDoc,
        around: &[Around],
        meta: &mut MetaCoercer<'_>,
    ) -> Result<Option<DynDoc>, SchemaError> {
        // f(x): the surrounding object; `NewRootObjectFunc` needs an object.
        let mut doc = DynDoc::null();
        let mut id = doc
            .clone_subtree_from(orig, orig.root())
            .map_err(|e| arena(&e))?;
        for step in around.iter().rev() {
            id = match step {
                Around::Child(k) => doc.alloc_object(&[(k.as_str(), id)]),
                Around::Index => doc.alloc_array(&[id]),
            }
            .map_err(|e| arena(&e))?;
        }
        if !matches!(
            doc.get(id).map(rk_dyndoc::ValueRef::raw),
            Some(DynNode::Object(_))
        ) {
            return Err(schema_err(
                SchemaErrorKind::InvalidDefault,
                "",
                "failed to prune default value: object root default value must be of object type",
            ));
        }
        doc.set_at_path("", id).map_err(|e| arena(&e))?;
        // objectmeta.Coerce(nil, obj, root, isResourceRoot=true, dropInvalidFields=true)
        let root = doc.root();
        self.coerce_meta(self.root, &mut doc, root, true, meta, 0)?;
        // pruning.Prune(obj, root, isResourceRoot=true)
        let pruned = self.prune_doc_at(self.root, true, &doc)?;
        // acc(obj)
        let mut at = pruned.root();
        for step in around {
            let Some(v) = pruned.get(at) else {
                return Ok(None);
            };
            let next = match (step, v.raw()) {
                (Around::Child(k), DynNode::Object(_)) => v.field(k),
                (Around::Index, DynNode::Array(_)) => v.array_iter().next(),
                // Upstream's accessor errors here; pruning keeps the
                // shape the wrapper built, so this cannot happen.
                _ => None,
            };
            let Some(next) = next else {
                return Ok(None);
            };
            at = next.node_id();
        }
        let mut out = DynDoc::null();
        let id = out.clone_subtree_from(&pruned, at).map_err(|e| arena(&e))?;
        out.set_at_path("", id).map_err(|e| arena(&e))?;
        Ok(Some(out.compact()))
    }

    /// Upstream `coercer.coerce` with `DropInvalidFields: true`.
    fn coerce_meta(
        &self,
        schema_id: SchemaNodeId,
        doc: &mut DynDoc,
        at: NodeId,
        embedded: bool,
        meta: &mut MetaCoercer<'_>,
        depth: usize,
    ) -> Result<(), SchemaError> {
        if depth > MAX_DEPTH {
            return Ok(());
        }
        let Some(sn) = self.node(schema_id) else {
            return Ok(());
        };
        let Some(v) = doc.get(at) else {
            return Ok(());
        };
        match v.raw() {
            DynNode::Object(_) => {
                if embedded {
                    let bad: Vec<String> = ["apiVersion", "kind"]
                        .into_iter()
                        .filter(|k| v.field(k).is_some_and(|f| f.as_str().is_none()))
                        .map(str::to_owned)
                        .collect();
                    if let Some(m) = v.field("metadata").map(rk_dyndoc::ValueRef::node_id) {
                        let mut sub = DynDoc::null();
                        let id = sub.clone_subtree_from(doc, m).map_err(|e| arena(&e))?;
                        sub.set_at_path("", id).map_err(|e| arena(&e))?;
                        if let Some(coerced) = meta(&sub) {
                            doc.replace_node_with_subtree(m, &coerced, coerced.root())
                                .map_err(|e| arena(&e))?;
                        }
                    }
                    if !bad.is_empty() {
                        let keys: Vec<&str> = bad.iter().map(String::as_str).collect();
                        let _removed = doc
                            .remove_object_fields_batch(at, &keys)
                            .map_err(|e| arena(&e))?;
                    }
                }
                let children: Vec<(SchemaNodeId, NodeId)> = doc
                    .get(at)
                    .into_iter()
                    .flat_map(rk_dyndoc::ValueRef::object_entries)
                    .filter_map(|(k, c)| {
                        let s = self.property(schema_id, k).or(match sn.additional_props {
                            AdditionalPropsCompiled::Schema(add) => Some(add),
                            _ => None,
                        })?;
                        Some((s, c.node_id()))
                    })
                    .collect();
                for (s, c) in children {
                    let emb = self
                        .node(s)
                        .is_some_and(super::compile::SchemaNode::is_embedded_resource);
                    self.coerce_meta(s, doc, c, emb, meta, depth + 1)?;
                }
            }
            DynNode::Array(_) => {
                let Some(items) = sn.items else {
                    return Ok(());
                };
                let elems: Vec<NodeId> = v.array_iter().map(rk_dyndoc::ValueRef::node_id).collect();
                let emb = self
                    .node(items)
                    .is_some_and(super::compile::SchemaNode::is_embedded_resource);
                for c in elems {
                    self.coerce_meta(items, doc, c, emb, meta, depth + 1)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Upstream `schemaHasUnprunedDefaults`: whether [`Self::prune_defaults`]
    /// would change any default (an error counts as no, as upstream ignores
    /// it). An old object with such a default lifts `requirePrunedDefaults`
    /// for an update.
    #[must_use]
    pub fn has_unpruned_defaults(&self, meta: &mut MetaCoercer<'_>) -> bool {
        self.clone().prune_defaults(meta).unwrap_or(false)
    }
}
