//! Upstream `ValidateDefaults`, ported literally from apiextensions-apiserver
//! v0.37.3 `pkg/apiserver/schema/defaulting/validation.go` (F-320 audit2
//! R6-2..R6-5), with the helpers it calls: `objectmeta.Coerce` with
//! `dropInvalidFields=false` (`objectmeta/algorithm.go:58-140`),
//! `objectmeta.Validate` (`objectmeta/validation.go:34-128`) and the
//! surrounding-object builder (`defaulting/surroundingobject.go:63-150`).
//!
//! `validate` (`validation.go:61-199`) visits ONLY `items` and `properties`
//! (`:168-196`, "do not follow additionalProperties because defaults are
//! forbidden there"); a default under `additionalProperties` is never
//! checked on its own (R6-5), though values in a parent's default are.
//! For each `default` it checks the SUPPLIED value, never one with child
//! defaults filled in (R6-4):
//! - outside `apiVersion` / `kind` / `metadata` (`:121-165`): with
//!   `requirePrunedDefaults`, pruning ([`crate::pruning`]) must not change it.
//!   Then, in order and stopping at the first that fails, the embedded
//!   `apiVersion` / `kind` / `metadata` are coerced with
//!   `dropInvalidFields=false`, typed metadata must be valid, the value must
//!   pass [`CompiledSchema::validate_openapi_value`] (declared type, raw
//!   format: R6-2), and the node's CEL rules must pass with `oldSelf` = the
//!   default and again, ratcheting being on, with no old value, within the
//!   one runtime cost budget (R6-3);
//! - under an embedded resource's (or the root's) `apiVersion` / `kind` /
//!   `metadata` (`:78-120`): the default is wrapped in its surrounding object
//!   (with TypeMeta `validation/v1` `Validation`), which must coerce and
//!   validate as metadata; then the value and CEL checks as above.
//!
//! Typed `ObjectMeta` decoding and validation, and CEL, live outside this
//! crate: [`DefaultChecks`] supplies them.

use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldErrorType, FieldPath, is_dns1035_label,
};
use rk_dyndoc::{DynDoc, DynNode, NodeId, ValueRef};

use crate::compile::{AdditionalPropsCompiled, CompiledSchema, SchemaNodeId};
use crate::error::ValidationErrorKind;

const MAX_DEPTH: usize = 128;

/// One step from the schema root to the node whose default is validated.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SchemaStep<'a> {
    /// `properties[name]`.
    Property(&'a str),
    /// `items`.
    Items,
}

/// What [`CompiledSchema::validate_defaults`] needs from outside `rk-schema`.
pub trait DefaultChecks {
    /// `GetObjectMetaWithOptions(DropMalformedFields: false)`, then
    /// `SetObjectMeta` and the removal of a zero `creationTimestamp`, for one
    /// `metadata` value: `Ok(coerced)`, or `Err(decode error)`
    /// (`objectmeta/coerce.go:56-114`).
    ///
    /// # Errors
    /// The `ObjectMeta` decode error.
    fn coerce_metadata(&mut self, metadata: &DynDoc) -> Result<DynDoc, String>;

    /// The `metadata` case of `validateEmbeddedResource`
    /// (`objectmeta/validation.go:115-125`): the decode error, or
    /// `ValidateObjectMetaDeclaratively` (name `fakename` when empty), at
    /// `path`.
    fn validate_metadata(&mut self, metadata: &DynDoc, path: &FieldPath) -> ErrorList;

    /// `cel.NewValidator(s, isResourceRoot).Validate(path, s, value, old,
    /// budget)` for the node `site` leads to: `None` when no rule applies,
    /// else the errors (under `path`) and the remaining budget, negative once
    /// exhausted. Errors are never ratcheted.
    fn validate_cel(
        &mut self,
        site: &[SchemaStep<'_>],
        is_resource_root: bool,
        path: &FieldPath,
        value: &DynDoc,
        old: Option<&DynDoc>,
        budget: i64,
    ) -> Option<(ErrorList, i64)>;
}

/// [`DefaultChecks`] for a schema used without CRD machinery: `metadata`
/// is kept as written and no CEL rule is evaluated. CRD admission uses
/// `rk-crd`'s checks instead.
#[derive(Copy, Clone, Debug, Default)]
pub struct SchemaOnly;

impl DefaultChecks for SchemaOnly {
    fn coerce_metadata(&mut self, metadata: &DynDoc) -> Result<DynDoc, String> {
        Ok(metadata.clone())
    }

    fn validate_metadata(&mut self, _: &DynDoc, _: &FieldPath) -> ErrorList {
        ErrorList::new()
    }

    fn validate_cel(
        &mut self,
        _: &[SchemaStep<'_>],
        _: bool,
        _: &FieldPath,
        _: &DynDoc,
        _: Option<&DynDoc>,
        _: i64,
    ) -> Option<(ErrorList, i64)> {
        None
    }
}

/// A step of a `SurroundingObjectFunc`.
#[derive(Clone, Debug)]
enum Around {
    Child(String),
    Index,
}

/// A Go `*field.Path` that may be nil (the metadata checks of a default
/// inside `metadata` run with a nil path, `validation.go:88-90`).
#[derive(Clone, Debug)]
struct GoPath(Option<FieldPath>);

impl GoPath {
    fn child(&self, name: &str) -> Self {
        Self(Some(match &self.0 {
            Some(p) => p.child(name),
            None => FieldPath::new(name),
        }))
    }

    fn key(&self, key: &str) -> Self {
        Self(Some(match &self.0 {
            Some(p) => p.key(key),
            None => FieldPath::new(&format!("[{key}]")),
        }))
    }

    fn index(&self, i: usize) -> Self {
        Self(Some(match &self.0 {
            Some(p) => p.index(i),
            None => FieldPath::new(&format!("[{i}]")),
        }))
    }

    fn path(&self) -> FieldPath {
        self.0.clone().unwrap_or_else(|| FieldPath::new(""))
    }
}

const fn is_meta_field(key: &str) -> bool {
    matches!(key.as_bytes(), b"apiVersion" | b"kind" | b"metadata")
}

/// `field.Error.BadValue` of a JSON value as Go prints it.
fn bad_value(v: ValueRef<'_>) -> BadValue {
    match v.raw() {
        DynNode::Null => BadValue::Null,
        DynNode::Bool(b) => BadValue::Bool(b),
        DynNode::Int(i) => BadValue::Int(i),
        DynNode::String(_) => BadValue::Str(v.as_str().unwrap_or_default().to_owned()),
        DynNode::Uint(_) | DynNode::Float(_) | DynNode::Array(_) | DynNode::Object(_) => {
            let mut out = Vec::new();
            v.doc().encode_node_canonical(v.node_id(), &mut out);
            BadValue::GoSyntax(String::from_utf8(out).unwrap_or_default())
        }
    }
}

/// `utilerrors.NewAggregate(errs).Error()`.
fn aggregate(errs: &ErrorList) -> String {
    let msgs: Vec<String> = errs.iter().map(ToString::to_string).collect();
    match msgs.as_slice() {
        [one] => one.clone(),
        _ => format!("[{}]", msgs.join(", ")),
    }
}

const fn field_type(kind: ValidationErrorKind) -> FieldErrorType {
    match kind {
        ValidationErrorKind::Required => FieldErrorType::Required,
        ValidationErrorKind::Invalid => FieldErrorType::Invalid,
        ValidationErrorKind::NotSupported => FieldErrorType::NotSupported,
        ValidationErrorKind::Duplicate => FieldErrorType::Duplicate,
        ValidationErrorKind::Forbidden => FieldErrorType::Forbidden,
        ValidationErrorKind::TooLong => FieldErrorType::TooLong,
        ValidationErrorKind::TooMany => FieldErrorType::TooMany,
        ValidationErrorKind::TooFew => FieldErrorType::TooFew,
        ValidationErrorKind::TooShort => FieldErrorType::TooShort,
        ValidationErrorKind::TypeInvalid => FieldErrorType::TypeInvalid,
    }
}

/// `kubeOpenAPIResultToFieldErrors(pth, result)`
/// (`apiserver/validation/validation.go:165-241`): each error keeps its
/// type, value and relative field under `pth`. An error without a separate
/// value carries it in a detail that starts with the type's own prefix.
fn openapi_errors(pth: &FieldPath, errs: crate::error::ErrorList) -> ErrorList {
    let mut out = ErrorList::new();
    for e in errs {
        let type_ = field_type(e.kind);
        let field = if e.field.is_empty() {
            pth.clone()
        } else {
            pth.child(&e.field)
        };
        let stripped = (e.bad_value == BadValue::Omitted)
            .then(|| e.detail.strip_prefix(type_.as_str()))
            .flatten()
            .map(|rest| rest.strip_prefix(": ").unwrap_or(rest).to_owned());
        let detail = stripped.unwrap_or(e.detail);
        out.push(FieldError::new(type_, &field, e.bad_value, detail));
    }
    out
}

/// A copy of the subtree at `id`.
fn copy_of(doc: &DynDoc, id: NodeId) -> Result<DynDoc, String> {
    let mut out = DynDoc::null();
    let root = out.clone_subtree_from(doc, id).map_err(|e| e.to_string())?;
    out.set_at_path("", root).map_err(|e| e.to_string())?;
    Ok(out)
}

/// `NewRootObjectFunc().WithTypeMeta({validation/v1, Validation})` composed
/// with `around` (`surroundingobject.go:63-94`), applied to `default`.
fn surround(default: &DynDoc, around: &[Around]) -> Result<DynDoc, String> {
    let s = |e: rk_dyndoc::Error| e.to_string();
    let mut doc = DynDoc::null();
    let mut id = doc.clone_subtree_from(default, default.root()).map_err(s)?;
    for step in around.iter().rev() {
        id = match step {
            Around::Child(k) => doc.alloc_object(&[(k.as_str(), id)]),
            Around::Index => doc.alloc_array(&[id]),
        }
        .map_err(s)?;
    }
    let entries: Vec<(String, NodeId)> = match doc.get(id) {
        Some(v) if matches!(v.raw(), DynNode::Object(_)) => v
            .object_entries()
            .map(|(k, c)| (k.to_owned(), c.node_id()))
            .collect(),
        _ => return Err("object root default value must be of object type".to_owned()),
    };
    let mut entries = entries;
    for (key, value) in [("kind", "Validation"), ("apiVersion", "validation/v1")] {
        if !entries.iter().any(|(k, _)| k == key) {
            entries.push((key.to_owned(), doc.alloc_str(value).map_err(s)?));
        }
    }
    let refs: Vec<(&str, NodeId)> = entries.iter().map(|(k, c)| (k.as_str(), *c)).collect();
    let root = doc.alloc_object(&refs).map_err(s)?;
    doc.set_at_path("", root).map_err(s)?;
    Ok(doc)
}

struct Walk<'s, 'c> {
    schema: &'s CompiledSchema,
    checks: &'c mut dyn DefaultChecks,
    require_pruned: bool,
    errs: ErrorList,
    remaining: i64,
}

impl<'s> Walk<'s, '_> {
    /// `s.XEmbeddedResource`, with `ValidateDefaults`' resource-root clone.
    fn embedded(&self, node: SchemaNodeId) -> bool {
        (node == self.schema.root && self.schema.crd_root)
            || self
                .schema
                .node(node)
                .is_some_and(crate::compile::SchemaNode::is_embedded_resource)
    }

    /// `validate` (`validation.go:61-199`). `Err` is upstream's `error`;
    /// `Ok(true)` stops the walk once the cost budget is exhausted.
    #[allow(clippy::too_many_arguments)]
    fn walk(
        &mut self,
        node: SchemaNodeId,
        pth: &FieldPath,
        root: SchemaNodeId,
        around: &mut Vec<Around>,
        inside_meta: bool,
        site: &mut Vec<SchemaStep<'s>>,
        depth: usize,
    ) -> Result<bool, String> {
        let schema = self.schema;
        let Some(sn) = schema.node(node) else {
            return Ok(false);
        };
        if depth > MAX_DEPTH {
            return Ok(false);
        }
        // `:67-71`: an embedded resource starts a fresh surrounding object.
        let embedded = self.embedded(node);
        let mut fresh = Vec::new();
        let (around, root, inside_meta) = if embedded {
            (&mut fresh, node, false)
        } else {
            (around, root, inside_meta)
        };
        let is_resource_root = node == root;
        if let Some(default) = sn.default_idx.and_then(|i| schema.defaults.get(i as usize)) {
            let dpth = pth.child("default");
            if inside_meta {
                self.check_inside_meta(node, root, default, around, &dpth, site, is_resource_root)?;
            } else {
                self.check_default(node, embedded, default, &dpth, site, is_resource_root);
            }
            if self.remaining < 0 {
                return Ok(true);
            }
        }
        if let Some(items) = sn.items {
            around.push(Around::Index);
            site.push(SchemaStep::Items);
            let stop = self.walk(
                items,
                &pth.child("items"),
                root,
                around,
                inside_meta,
                site,
                depth + 1,
            );
            around.pop();
            site.pop();
            if stop? {
                return Ok(true);
            }
        }
        for prop in schema.prop_slice(sn.props) {
            let k = schema.str_by_idx(prop.name_idx);
            let sub_inside_meta = inside_meta || (embedded && is_meta_field(k));
            around.push(Around::Child(k.to_owned()));
            site.push(SchemaStep::Property(k));
            let stop = self.walk(
                prop.node,
                &pth.child("properties").key(k),
                root,
                around,
                sub_inside_meta,
                site,
                depth + 1,
            );
            around.pop();
            site.pop();
            if stop? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// `validation.go:121-165`.
    fn check_default(
        &mut self,
        node: SchemaNodeId,
        embedded: bool,
        default: &DynDoc,
        dpth: &FieldPath,
        site: &[SchemaStep<'s>],
        is_resource_root: bool,
    ) {
        let whole = || bad_value(default.root_ref());
        if self.require_pruned {
            match self.schema.prune_value(node, embedded, default) {
                Ok(p) if p.subtree_eq(p.root(), default, default.root()) => {}
                Ok(_) => self.errs.push(FieldError::invalid(
                    dpth,
                    whole(),
                    "must not have unknown fields",
                )),
                Err(e) => self
                    .errs
                    .push(FieldError::invalid(dpth, whole(), e.to_string())),
            }
        }
        let mut working = default.clone();
        let root = working.root();
        let path = GoPath(Some(dpth.clone()));
        if let Err(e) = self.coerce(&path, &mut working, root, node, embedded, 0) {
            self.errs.push(e);
            return;
        }
        let meta = self.validate_meta(&path, &working, working.root(), node, embedded, 0);
        if !meta.is_empty() {
            self.errs.append(meta);
            return;
        }
        let value = openapi_errors(dpth, self.schema.validate_openapi_value(node, &working));
        if !value.is_empty() {
            self.errs.append(value);
            return;
        }
        self.cel(site, is_resource_root, dpth, &working);
    }

    /// `validation.go:78-120`.
    #[allow(clippy::too_many_arguments)]
    fn check_inside_meta(
        &mut self,
        node: SchemaNodeId,
        root: SchemaNodeId,
        default: &DynDoc,
        around: &[Around],
        dpth: &FieldPath,
        site: &[SchemaStep<'s>],
        is_resource_root: bool,
    ) -> Result<(), String> {
        let mut obj = surround(default, around)
            .map_err(|e| format!("failed to validate default value inside metadata: {e}"))?;
        let whole = || bad_value(default.root_ref());
        let nil = GoPath(None);
        let obj_root = obj.root();
        if let Err(e) = self.coerce(&nil, &mut obj, obj_root, root, true, 0) {
            self.errs.push(FieldError::invalid(
                dpth,
                whole(),
                format!("must result in valid metadata: {e}"),
            ));
            return Ok(());
        }
        let meta = self.validate_meta(&nil, &obj, obj.root(), root, true, 0);
        if !meta.is_empty() {
            self.errs.push(FieldError::invalid(
                dpth,
                whole(),
                format!("must result in valid metadata: {}", aggregate(&meta)),
            ));
            return Ok(());
        }
        let value = openapi_errors(dpth, self.schema.validate_openapi_value(node, default));
        if !value.is_empty() {
            self.errs.append(value);
            return Ok(());
        }
        self.cel(site, is_resource_root, dpth, default);
        Ok(())
    }

    /// The CEL step of `validation.go:94-120,138-164`.
    fn cel(
        &mut self,
        site: &[SchemaStep<'s>],
        is_resource_root: bool,
        dpth: &FieldPath,
        value: &DynDoc,
    ) {
        let Some((errs, mut remaining)) = self.checks.validate_cel(
            site,
            is_resource_root,
            dpth,
            value,
            Some(value),
            self.remaining,
        ) else {
            return;
        };
        let clean = errs.is_empty();
        self.errs.append(errs);
        // CRDValidationRatcheting is on: also an update from nothing.
        if clean {
            if let Some((errs, without_old)) =
                self.checks
                    .validate_cel(site, is_resource_root, dpth, value, None, self.remaining)
            {
                self.errs.append(errs);
                remaining = remaining.min(without_old);
            }
        }
        self.remaining = remaining;
    }

    /// `coercer.coerce` with `DropInvalidFields: false`
    /// (`objectmeta/algorithm.go:73-140`): the first error.
    fn coerce(
        &mut self,
        pth: &GoPath,
        doc: &mut DynDoc,
        at: NodeId,
        node: SchemaNodeId,
        embedded: bool,
        depth: usize,
    ) -> Result<(), FieldError> {
        let schema = self.schema;
        let (Some(sn), Some(v)) = (schema.node(node), doc.get(at)) else {
            return Ok(());
        };
        if depth > MAX_DEPTH {
            return Ok(());
        }
        let internal =
            |p: &GoPath, e: &dyn ToString| FieldError::internal(&p.path(), e.to_string());
        match v.raw() {
            DynNode::Object(_) => {
                let entries: Vec<(String, NodeId)> = v
                    .object_entries()
                    .map(|(k, c)| (k.to_owned(), c.node_id()))
                    .collect();
                for (k, c) in entries {
                    if embedded {
                        let value = doc.get(c);
                        match k.as_str() {
                            "apiVersion" | "kind"
                                if value.is_some_and(|v| v.as_str().is_none()) =>
                            {
                                return Err(FieldError::invalid(
                                    &pth.child(&k).path(),
                                    value.map_or(BadValue::Null, bad_value),
                                    "must be a string",
                                ));
                            }
                            "metadata" => {
                                let sub = copy_of(doc, c).map_err(|e| internal(pth, &e))?;
                                match self.checks.coerce_metadata(&sub) {
                                    Err(e) => {
                                        return Err(FieldError::invalid(
                                            &pth.child("metadata").path(),
                                            bad_value(sub.root_ref()),
                                            e,
                                        ));
                                    }
                                    Ok(meta) => doc
                                        .replace_node_with_subtree(c, &meta, meta.root())
                                        .map_err(|e| internal(pth, &e))?,
                                }
                            }
                            _ => {}
                        }
                    }
                    let child = match (schema.property(node, &k), sn.additional_props) {
                        (Some(p), _) => Some((p, pth.child(&k))),
                        (None, AdditionalPropsCompiled::Schema(a)) => Some((a, pth.key(&k))),
                        (None, _) => None,
                    };
                    if let Some((cs, cp)) = child {
                        let emb = self.child_embedded(cs);
                        self.coerce(&cp, doc, c, cs, emb, depth + 1)?;
                    }
                }
            }
            DynNode::Array(_) => {
                let Some(items) = sn.items else {
                    return Ok(());
                };
                // Collected: the loop below borrows `doc` mutably.
                let elems: Vec<NodeId> = v.array_iter().map(rk_dyndoc::ValueRef::node_id).collect();
                let emb = self.child_embedded(items);
                for (i, &c) in elems.iter().enumerate() {
                    self.coerce(&pth.index(i), doc, c, items, emb, depth + 1)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn child_embedded(&self, node: SchemaNodeId) -> bool {
        self.schema
            .node(node)
            .is_some_and(crate::compile::SchemaNode::is_embedded_resource)
    }

    /// `objectmeta.validate` (`objectmeta/validation.go:47-76`).
    fn validate_meta(
        &mut self,
        pth: &GoPath,
        doc: &DynDoc,
        at: NodeId,
        node: SchemaNodeId,
        embedded: bool,
        depth: usize,
    ) -> ErrorList {
        let mut errs = ErrorList::new();
        let schema = self.schema;
        let (Some(sn), Some(v)) = (schema.node(node), doc.get(at)) else {
            return errs;
        };
        if depth > MAX_DEPTH {
            return errs;
        }
        match v.raw() {
            DynNode::Object(_) => {
                if embedded {
                    errs.append(self.validate_embedded(pth, v));
                }
                for (k, c) in v.object_entries() {
                    let child = match (schema.property(node, k), sn.additional_props) {
                        (Some(p), _) => Some((p, pth.child(k))),
                        (None, AdditionalPropsCompiled::Schema(a)) => Some((a, pth.key(k))),
                        (None, _) => None,
                    };
                    if let Some((cs, cp)) = child {
                        let emb = self.child_embedded(cs);
                        errs.append(self.validate_meta(&cp, doc, c.node_id(), cs, emb, depth + 1));
                    }
                }
            }
            DynNode::Array(_) => {
                if let Some(items) = sn.items {
                    let emb = self.child_embedded(items);
                    for (i, c) in v.array_iter().enumerate() {
                        errs.append(self.validate_meta(
                            &pth.index(i),
                            doc,
                            c.node_id(),
                            items,
                            emb,
                            depth + 1,
                        ));
                    }
                }
            }
            _ => {}
        }
        errs
    }

    /// `validateEmbeddedResource` (`objectmeta/validation.go:84-128`).
    fn validate_embedded(&mut self, pth: &GoPath, x: ValueRef<'_>) -> ErrorList {
        let mut errs = ErrorList::new();
        for key in ["apiVersion", "kind"] {
            if x.field(key).is_none() {
                errs.push(FieldError::required(&pth.child(key).path(), ""));
            }
        }
        for (k, v) in x.object_entries() {
            let at = pth.child(k).path();
            match (k, v.as_str()) {
                ("apiVersion" | "kind", None) => {
                    errs.push(FieldError::invalid(&at, bad_value(v), "must be a string"));
                }
                ("apiVersion" | "kind", Some("")) => {
                    errs.push(FieldError::invalid(&at, "", "must not be empty"));
                }
                // `schema.ParseGroupVersion`: at most one `/` (or exactly "/").
                ("apiVersion", Some(gv)) if gv != "/" && gv.matches('/').count() > 1 => {
                    errs.push(FieldError::invalid(
                        &at,
                        gv,
                        format!("unexpected GroupVersion string: {gv}"),
                    ));
                }
                ("kind", Some(kind)) => {
                    let bad = is_dns1035_label(&kind.to_lowercase());
                    if !bad.is_empty() {
                        errs.push(FieldError::invalid(
                            &at,
                            kind,
                            format!(
                                "may have mixed case, but should otherwise match: {}",
                                bad.join(",")
                            ),
                        ));
                    }
                }
                ("metadata", _) => match copy_of(v.doc(), v.node_id()) {
                    Ok(meta) => errs.append(self.checks.validate_metadata(&meta, &at)),
                    Err(e) => errs.push(FieldError::internal(&at, e)),
                },
                _ => {}
            }
        }
        errs
    }
}

impl CompiledSchema {
    /// Upstream `ValidateDefaults(ctx, pth, s, isResourceRoot=true,
    /// requirePrunedDefaults)` on the schema this was compiled from (see the
    /// module docs), with `cost_budget` (`celconfig.RuntimeCELCostBudget`) shared by
    /// every default's CEL rules. Errors carry their upstream type, value
    /// and field path under `pth` (`...openAPIV3Schema.properties[spec].default`).
    /// Upstream's internal error becomes `Invalid(pth, "", err)`, as its CRD
    /// validation reports it (`apis/apiextensions/validation/validation.go:965-967`).
    ///
    /// Run it on the defaults as written, before
    /// [`CompiledSchema::prune_defaults`] replaces them for serving.
    pub fn validate_defaults(
        &self,
        pth: &FieldPath,
        require_pruned_defaults: bool,
        checks: &mut dyn DefaultChecks,
        cost_budget: i64,
    ) -> ErrorList {
        let mut walk = Walk {
            schema: self,
            checks,
            require_pruned: require_pruned_defaults,
            errs: ErrorList::new(),
            remaining: cost_budget,
        };
        let root = self.root;
        match walk.walk(root, pth, root, &mut Vec::new(), false, &mut Vec::new(), 0) {
            Ok(_) => walk.errs,
            Err(e) => {
                let mut errs = ErrorList::new();
                errs.push(FieldError::invalid(pth, "", e));
                errs
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::{CompileOptions, SchemaAdmission};

    /// `(reason, field)` of every default error of `spec.properties = props`.
    fn errors(props: &str, require_pruned: bool) -> Vec<(&'static str, String)> {
        let json = format!(
            r#"{{"type": "object", "properties": {{"spec": {{"type": "object", "properties": {props}}}}}}}"#
        );
        let opts = CompileOptions {
            admission: SchemaAdmission::Stored,
            ..CompileOptions::default()
        };
        let props = crate::props::JsonSchemaProps::from_json(json.as_bytes()).expect("props");
        let schema = CompiledSchema::compile_with_options(&props, &opts).expect("compile");
        schema
            .validate_defaults(
                &FieldPath::new("s"),
                require_pruned,
                &mut SchemaOnly,
                1_000_000,
            )
            .iter()
            .map(|e| (e.type_.reason(), e.field.clone()))
            .collect()
    }

    const P: &str = "s.properties[spec].properties[p].default";

    /// F-320 audit2 R6-5: defaults under `additionalProperties` are not
    /// checked on their own (`validation.go:168`).
    #[test]
    fn f320_r7_defaults_under_additional_properties_are_not_walked() {
        let props = r#"{"m": {"type": "object", "additionalProperties": {"type": "object",
            "properties": {"x": {"type": "integer", "default": "legacy"}}}}}"#;
        assert_eq!(errors(props, true), vec![]);
        // A default in `items` and `properties` is.
        let props = r#"{"l": {"type": "array", "items": {"type": "object",
            "properties": {"x": {"type": "integer", "default": "legacy"}}}}}"#;
        assert_eq!(
            errors(props, true),
            vec![(
                "FieldValueTypeInvalid",
                "s.properties[spec].properties[l].items.properties[x].default".to_owned()
            )]
        );
    }

    /// F-320 audit2 R6-4: the supplied default is validated before any child
    /// default could fill it, in both directions.
    #[test]
    fn f320_r7_supplied_defaults_are_validated_as_written() {
        let required = r#"{"p": {"type": "object", "default": {}, "required": ["x"],
            "properties": {"x": {"type": "string", "default": "a"}}}}"#;
        assert_eq!(
            errors(required, true),
            vec![("FieldValueRequired", format!("{P}.x"))]
        );
        let max = r#"{"p": {"type": "object", "default": {"x": "a"}, "maxProperties": 1,
            "properties": {"x": {"type": "string"}, "y": {"type": "string", "default": "b"}}}}"#;
        assert_eq!(errors(max, true), vec![]);
    }

    /// F-320 audit2 R6-2: the declared type of an int-or-string node is
    /// enforced on its default.
    #[test]
    fn f320_r7_typed_int_or_string_defaults_meet_the_declared_type() {
        let props =
            r#"{"p": {"type": "string", "x-kubernetes-int-or-string": true, "default": 7}}"#;
        assert_eq!(
            errors(props, true),
            vec![("FieldValueTypeInvalid", P.to_owned())]
        );
        let props = r#"{"p": {"x-kubernetes-int-or-string": true, "default": 7}}"#;
        assert_eq!(errors(props, true), vec![]);
    }

    /// `requirePrunedDefaults` prunes with [`crate::pruning`] (R6-1), and is
    /// reported beside the value checks.
    #[test]
    fn f320_r7_required_pruning_uses_the_upstream_algorithm() {
        let props = r#"{"p": {"type": "array", "x-kubernetes-preserve-unknown-fields": true,
            "items": {"type": "object", "properties": {"a": {"type": "string"}}},
            "default": [{"a": "1", "b": "2"}]}}"#;
        assert_eq!(errors(props, true), vec![]);
        let props = r#"{"p": {"type": "object", "additionalProperties": true,
            "default": {"k": {"extra": 1}}}}"#;
        assert_eq!(
            errors(props, true),
            vec![("FieldValueInvalid", P.to_owned())]
        );
        assert_eq!(errors(props, false), vec![]);
    }

    /// An embedded resource's default must carry a typed `apiVersion` and
    /// `kind` (`objectmeta/validation.go:86-113`).
    #[test]
    fn f320_r7_embedded_defaults_check_type_meta() {
        let props = r#"{"p": {"type": "object", "x-kubernetes-embedded-resource": true,
            "properties": {"s": {"type": "string"}}, "default": {"kind": "Bad_Kind", "s": "v"}}}"#;
        assert_eq!(
            errors(props, true),
            vec![
                ("FieldValueRequired", format!("{P}.apiVersion")),
                ("FieldValueInvalid", format!("{P}.kind")),
            ]
        );
        let props = r#"{"p": {"type": "object", "x-kubernetes-embedded-resource": true,
            "properties": {"s": {"type": "string"}}, "default": {"apiVersion": 1, "kind": "K"}}}"#;
        assert_eq!(
            errors(props, true),
            vec![("FieldValueInvalid", format!("{P}.apiVersion"))]
        );
    }
}
