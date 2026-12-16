//! Upstream `objectmeta.GetObjectMetaWithOptions` plus `SetObjectMeta` for
//! the `metadata` of a default value: with `DropMalformedFields: true` when
//! a schema is served ([`rk_schema::CompiledSchema::prune_defaults`], F-320
//! audit2 R5-2), with `false` when a default is admitted
//! ([`rk_schema::CompiledSchema::validate_defaults`], R6-3), and the typed
//! `ObjectMeta` validation of an embedded resource's default
//! (`objectmeta/validation.go:115-125`). [`CrdDefaultChecks`] hands them,
//! and the version's CEL rules, to `validate_defaults`.

use rk_api_meta::ObjectMeta;
use rk_api_meta::validation::{
    BadValue, ErrorList, FieldError, FieldPath, validate_generic_object_meta,
    validate_path_segment_name,
};
use rk_dyndoc::{DynDoc, DynNode, NodeId};
use rk_schema::{DefaultChecks, SchemaStep};
use rk_wire::{DecodeOptions, FieldValidation};

use crate::cel::CelTree;

/// The JSON `utiljson.Marshal` gives the decoded value at `id` (Go spells
/// a `float64` without `.0`, so `1` still decodes into an `int64` field).
fn go_json(doc: &DynDoc, id: NodeId, out: &mut Vec<u8>, depth: usize) -> Option<()> {
    if depth > 64 {
        return None;
    }
    let v = doc.get(id)?;
    match v.raw() {
        DynNode::Null => out.extend_from_slice(b"null"),
        DynNode::Bool(b) => out.extend_from_slice(if b { b"true" } else { b"false" }),
        DynNode::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
        DynNode::Uint(u) => out.extend_from_slice(u.to_string().as_bytes()),
        DynNode::Float(f) => rk_api_meta::write_json_float(f, out),
        DynNode::String(_) => rk_api_meta::write_json_string(v.as_str().unwrap_or(""), out),
        DynNode::Array(_) => {
            out.push(b'[');
            for (i, e) in v.array_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                go_json(doc, e.node_id(), out, depth + 1)?;
            }
            out.push(b']');
        }
        DynNode::Object(_) => {
            out.push(b'{');
            for (i, (k, e)) in v.object_entries().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                rk_api_meta::write_json_string(k, out);
                out.push(b':');
                go_json(doc, e.node_id(), out, depth + 1)?;
            }
            out.push(b'}');
        }
    }
    Some(())
}

fn decode(raw: &[u8]) -> Option<ObjectMeta> {
    decode_err(raw).ok()
}

/// `utiljson.Unmarshal(metadataBytes, &metav1.ObjectMeta{})`: unknown
/// fields are ignored, a field of the wrong type fails the whole decode.
fn decode_err(raw: &[u8]) -> Result<ObjectMeta, String> {
    let opts = DecodeOptions {
        validation: FieldValidation::Ignore,
        ..DecodeOptions::default()
    };
    rk_wire::decode_json(raw, &opts, &mut Vec::new()).map_err(|e| e.to_string())
}

/// `GetObjectMetaWithOptions(DropMalformedFields: false)`.
fn decode_strict(meta: &DynDoc) -> Result<ObjectMeta, String> {
    let mut raw = Vec::with_capacity(128);
    go_json(meta, meta.root(), &mut raw, 0)
        .ok_or_else(|| "metadata is nested too deeply".to_owned())?;
    decode_err(&raw)
}

/// `SetObjectMeta` and the removal of a zero `creationTimestamp`.
fn set_object_meta(decoded: &ObjectMeta) -> Option<DynDoc> {
    let mut out = Vec::with_capacity(128);
    rk_wire::encode_json(decoded, &mut out).ok()?;
    let mut doc = DynDoc::parse(&out).ok()?;
    // `if meta.CreationTimestamp.IsZero() { RemoveNestedField(..) }`
    if doc
        .root_ref()
        .field("creationTimestamp")
        .is_some_and(rk_dyndoc::ValueRef::is_null)
    {
        let root = doc.root();
        doc.remove_object_fields_batch(root, &["creationTimestamp"])
            .ok()?;
    }
    Some(doc.compact())
}

fn whole(meta: &DynDoc) -> BadValue {
    BadValue::GoSyntax(meta.to_canonical_json())
}

/// The `metadata` case of upstream `coercer.coerce` with
/// `DropInvalidFields: false` (`objectmeta/algorithm.go:91-114`).
pub(crate) fn coerce_object_meta_strict(meta: &DynDoc) -> Result<DynDoc, String> {
    let decoded = decode_strict(meta)?;
    set_object_meta(&decoded).ok_or_else(|| "failed to re-encode metadata".to_owned())
}

/// The `metadata` case of `validateEmbeddedResource`
/// (`objectmeta/validation.go:115-125`): the decode error, else
/// `ValidateObjectMetaDeclaratively` (create, name `fakename` when empty, a
/// namespace required only when one is set, path-segment names).
pub(crate) fn validate_embedded_object_meta(meta: &DynDoc, path: &FieldPath) -> ErrorList {
    match decode_strict(meta) {
        Err(e) => {
            let mut errs = ErrorList::new();
            errs.push(FieldError::invalid(path, whole(meta), e));
            errs
        }
        Ok(mut m) => {
            if m.name.is_empty() {
                "fakename".clone_into(&mut m.name);
            }
            validate_generic_object_meta(
                &m,
                !m.namespace.is_empty(),
                validate_path_segment_name,
                path,
            )
        }
    }
}

/// [`DefaultChecks`] of CRD admission: typed `ObjectMeta` and the version's
/// compiled CEL rules (none when they failed to compile).
pub(crate) struct CrdDefaultChecks<'a> {
    pub(crate) cel: Option<&'a CelTree>,
}

impl DefaultChecks for CrdDefaultChecks<'_> {
    fn coerce_metadata(&mut self, metadata: &DynDoc) -> Result<DynDoc, String> {
        coerce_object_meta_strict(metadata)
    }

    fn validate_metadata(&mut self, metadata: &DynDoc, path: &FieldPath) -> ErrorList {
        validate_embedded_object_meta(metadata, path)
    }

    fn validate_cel(
        &mut self,
        site: &[SchemaStep<'_>],
        _is_resource_root: bool,
        path: &FieldPath,
        value: &DynDoc,
        old: Option<&DynDoc>,
        budget: i64,
    ) -> Option<(ErrorList, i64)> {
        let budget = u64::try_from(budget).unwrap_or(0);
        let (errs, remaining) = self.cel?.validate_at_site(
            site,
            path.as_str(),
            value.root_ref(),
            old.map(DynDoc::root_ref),
            budget,
        )?;
        let mut list = ErrorList::new();
        for e in errs {
            list.push(e);
        }
        let remaining = remaining.map_or(-1, |r| i64::try_from(r).unwrap_or(i64::MAX));
        Some((list, remaining))
    }
}

/// `Some(coerced metadata)`, or `None` (left as it is) when upstream's
/// decode fails outright: not an object and not decodable as a whole.
pub(crate) fn coerce_object_meta(meta: &DynDoc) -> Option<DynDoc> {
    let mut raw = Vec::with_capacity(128);
    go_json(meta, meta.root(), &mut raw, 0)?;
    let decoded = decode(&raw).or_else(|| {
        // Field by field, keeping each field that decodes on its own.
        let root = meta.root_ref();
        if !matches!(root.raw(), DynNode::Object(_)) {
            return None;
        }
        let mut good = Vec::with_capacity(raw.len());
        good.push(b'{');
        for (k, e) in root.object_entries() {
            let mut one = Vec::with_capacity(64);
            one.push(b'{');
            rk_api_meta::write_json_string(k, &mut one);
            one.push(b':');
            go_json(meta, e.node_id(), &mut one, 1)?;
            one.push(b'}');
            if decode(&one).is_some() {
                if good.len() > 1 {
                    good.push(b',');
                }
                good.extend_from_slice(one.get(1..one.len() - 1).unwrap_or_default());
            }
        }
        good.push(b'}');
        decode(&good)
    })?;
    set_object_meta(&decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coerce(raw: &str) -> Option<String> {
        let doc = DynDoc::parse_str(raw).unwrap();
        coerce_object_meta(&doc).map(|d| d.to_canonical_json())
    }

    #[test]
    fn f320_r6_metadata_coercion_matches_upstream() {
        // Unknown fields drop; a malformed field drops alone; `generation`
        // decoded as a Go float64 still fits int64.
        assert_eq!(
            coerce(r#"{"name":"a","extra":1,"labels":{"k":"v"}}"#).as_deref(),
            Some(r#"{"labels":{"k":"v"},"name":"a"}"#)
        );
        assert_eq!(
            coerce(r#"{"name":"a","labels":{"k":1}}"#).as_deref(),
            Some(r#"{"name":"a"}"#)
        );
        assert_eq!(
            coerce(r#"{"generation":1.0}"#).as_deref(),
            Some(r#"{"generation":1}"#)
        );
        assert_eq!(coerce("null").as_deref(), Some("{}"));
        assert_eq!(coerce(r#""x""#), None);
    }
}
