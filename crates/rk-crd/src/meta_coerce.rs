//! Upstream `objectmeta.GetObjectMetaWithOptions(DropMalformedFields: true)`
//! plus `SetObjectMeta` for the `metadata` of a default value
//! ([`rk_schema::CompiledSchema::prune_defaults`], F-320 audit2 R5-2).

use rk_api_meta::ObjectMeta;
use rk_dyndoc::{DynDoc, DynNode, NodeId};
use rk_wire::{DecodeOptions, FieldValidation};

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
    let opts = DecodeOptions {
        validation: FieldValidation::Ignore,
        ..DecodeOptions::default()
    };
    rk_wire::decode_json(raw, &opts, &mut Vec::new()).ok()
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
    let mut out = Vec::with_capacity(128);
    rk_wire::encode_json(&decoded, &mut out).ok()?;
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
