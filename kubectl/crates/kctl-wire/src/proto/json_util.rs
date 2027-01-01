//! Shared `DynDoc` JSON extraction helpers for typed wire decoders.

use kctl_dyndoc::{DynDoc, NodeId, ParseLimits, ScratchBuf, encode_node_json, parse_json};

use crate::error::{WireError, WireErrorKind, err_cold};

pub(crate) fn parse_json_doc(input: &[u8]) -> Result<DynDoc, WireError> {
    parse_json(input, ParseLimits::default())
        .map_err(|err| err_cold(WireErrorKind::InvalidJson, err.offset(), err.detail()))
}

pub(crate) fn field_str<'a>(doc: &'a DynDoc, id: NodeId, key: &str) -> Option<&'a str> {
    let field = doc.get_field(id, key)?;
    doc.as_str(field)
}

pub(crate) fn field_i64(doc: &DynDoc, id: NodeId, key: &str) -> Option<i64> {
    let field = doc.get_field(id, key)?;
    doc.as_i64(field)
}

pub(crate) fn owned_field_str(doc: &DynDoc, id: NodeId, key: &str) -> String {
    field_str(doc, id, key).unwrap_or("").to_owned()
}

pub(crate) fn optional_field_str(doc: &DynDoc, id: NodeId, key: &str) -> Option<String> {
    field_str(doc, id, key).map(str::to_owned)
}

pub(crate) fn optional_i32(doc: &DynDoc, id: NodeId, key: &str) -> Result<Option<i32>, WireError> {
    let Some(field) = doc.get_field(id, key) else {
        return Ok(None);
    };
    if doc.is_null(field) {
        return Ok(None);
    }
    let Some(value) = doc.as_i64(field) else {
        return Err(err_cold(
            WireErrorKind::InvalidField,
            field.index() as usize,
            "expected integer field",
        ));
    };
    i32::try_from(value).map(Some).map_err(|_err| {
        err_cold(
            WireErrorKind::InvalidField,
            field.index() as usize,
            "integer field out of i32 range",
        )
    })
}

pub(crate) fn require_object(doc: &DynDoc, id: NodeId) -> Result<(), WireError> {
    if doc.object(id).is_some() {
        Ok(())
    } else {
        Err(err_cold(
            WireErrorKind::InvalidField,
            id.index() as usize,
            "expected JSON object",
        ))
    }
}

pub(crate) fn require_array(doc: &DynDoc, id: NodeId) -> Result<&[NodeId], WireError> {
    doc.array(id).ok_or_else(|| {
        err_cold(
            WireErrorKind::InvalidField,
            id.index() as usize,
            "expected JSON array",
        )
    })
}

pub(crate) fn encode_node_string(doc: &DynDoc, id: NodeId) -> Result<String, WireError> {
    let mut out = ScratchBuf::with_capacity(128);
    encode_node_json(doc, id, &mut out)
        .map_err(|err| err_cold(WireErrorKind::InvalidField, 0, err.detail()))?;
    Ok(out.as_str().to_owned())
}

pub(crate) fn extract_string_pairs(
    doc: &DynDoc,
    object_id: NodeId,
) -> Result<Vec<(String, String)>, WireError> {
    let entries = doc.object(object_id).ok_or_else(|| {
        err_cold(
            WireErrorKind::InvalidField,
            object_id.index() as usize,
            "expected JSON object map",
        )
    })?;
    let mut pairs = Vec::with_capacity(entries.len());
    for entry in entries {
        let value = if doc.is_null(entry.val) {
            ""
        } else {
            doc.as_str(entry.val).ok_or_else(|| {
                err_cold(
                    WireErrorKind::InvalidField,
                    entry.val.index() as usize,
                    "expected string map value",
                )
            })?
        };
        pairs.push((doc.entry_key(entry).to_owned(), value.to_owned()));
    }
    Ok(pairs)
}
