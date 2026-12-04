//! RFC 7386 JSON Merge Patch (`application/merge-patch+json`) exactly as
//! `gopkg.in/evanphx/json-patch.v4` `MergePatch` (what `kube-apiserver` runs):
//!
//! * an object patch merges recursively into an object document: `null`
//!   deletes a member, members absent from (or `null` in) the document take
//!   the patch value with its `null` object members pruned, and any
//!   non-object patch value replaces the current one *verbatim*;
//! * an object patch against a non-object document becomes the document
//!   (nulls pruned); an array patch replaces the document (nulls pruned
//!   inside nested objects, `null` elements kept);
//! * a patch that is not JSON, is `null`, or is a bare scalar is
//!   `ErrBadJSONPatch` -> **400** `Invalid JSON Patch`.
//!
//! [`FieldValidation`] (apiserver default `Warn`): under `Warn` / `Strict` the
//! body is first strictly decoded as `map[string]interface{}`, so a top-level
//! array or scalar patch is **400** `error decoding patch: json: cannot
//! unmarshal array into Go value of type map[string]interface {}` and
//! duplicate members are strict errors; only `Ignore` lets a top-level array
//! patch replace the document as RFC 7386 describes.
//!
//! Recursion carries the remaining [`PatchLimits::max_depth`] budget and
//! fails (**422**) before descending past it, so a pre-parsed document of any
//! depth is rejected without exhausting the stack; the merged result is
//! bounded by the same limit whichever entry point is used.

use rk_dyndoc::{DynDoc, ValueKind, ValueRef};

use crate::PatchLimits;
use crate::error::{PatchError, bad_request, invalid, unknown};
use crate::gofmt::json_kind;
use crate::ov::{Map, Ov, depth_within, finish};
use crate::validation::{DecodeMsg, FieldValidation, Patched, StrictErrors, conclude, parse};
use std::borrow::Cow;

/// `jsonpatch.ErrBadJSONPatch`.
const BAD_PATCH: &str = "Invalid JSON Patch";

/// Parses `patch` and merges it into `original` under the apiserver default
/// [`FieldValidation::Warn`] (strict-decoding warnings are dropped).
pub fn apply(original: &DynDoc, patch: &[u8], limits: &PatchLimits) -> Result<DynDoc, PatchError> {
    apply_with_validation(original, patch, FieldValidation::default(), limits).map(|p| p.doc)
}

/// Parses `patch` and merges it into `original` under `fv`.
pub fn apply_with_validation(
    original: &DynDoc,
    patch: &[u8],
    fv: FieldValidation,
    limits: &PatchLimits,
) -> Result<Patched, PatchError> {
    let mut strict = StrictErrors::default();
    let msg = if fv.is_checked() {
        DecodeMsg::ErrorDecodingPatch
    } else {
        DecodeMsg::Fixed(BAD_PATCH)
    };
    let doc = parse(patch, limits.parse, fv, "", msg, &mut strict)?;
    run(original, &doc, fv, limits, strict)
}

/// Merges an already-parsed merge patch into `original` under
/// [`FieldValidation::Warn`].
pub fn apply_doc(
    original: &DynDoc,
    patch: &DynDoc,
    limits: &PatchLimits,
) -> Result<DynDoc, PatchError> {
    apply_doc_with_validation(original, patch, FieldValidation::default(), limits).map(|p| p.doc)
}

/// Merges an already-parsed merge patch under `fv` (duplicate members were
/// already collapsed by the parse, so no strict errors can be reported).
pub fn apply_doc_with_validation(
    original: &DynDoc,
    patch: &DynDoc,
    fv: FieldValidation,
    limits: &PatchLimits,
) -> Result<Patched, PatchError> {
    run(original, patch, fv, limits, StrictErrors::default())
}

fn run(
    original: &DynDoc,
    patch: &DynDoc,
    fv: FieldValidation,
    limits: &PatchLimits,
    strict: StrictErrors,
) -> Result<Patched, PatchError> {
    let (doc, p) = (original.root_ref(), patch.root_ref());
    if fv.is_checked() && !matches!(p.kind(), ValueKind::Object | ValueKind::Null) {
        return Err(bad_request(format!(
            "error decoding patch: json: cannot unmarshal {} into Go value of type map[string]interface {{}}",
            json_kind(p.kind())
        )));
    }
    let merged = match p.kind() {
        ValueKind::Object if doc.kind() == ValueKind::Object => {
            Ov::Obj(merge_docs(doc, p, limits.max_depth, limits.max_depth)?)
        }
        ValueKind::Object | ValueKind::Array if !doc.is_null() => Ov::Pruned(p),
        ValueKind::Object | ValueKind::Array => return Err(unknown("Invalid JSON Document")),
        _ => return Err(bad_request(BAD_PATCH)),
    };
    if depth_within(&merged, limits.max_depth).is_none() {
        return Err(too_deep(limits.max_depth));
    }
    conclude(finish(&merged)?, strict, fv)
}

#[cold]
#[inline(never)]
fn too_deep(max: usize) -> PatchError {
    invalid(format!(
        "patched document would exceed the maximum nesting depth {max}"
    ))
}

/// `mergeDocs`: sorted two-pointer merge of two arena objects. `budget` is
/// the nesting depth still available to the merged object (the same
/// accounting as [`depth_within`]), checked *before* recursing so a
/// pre-parsed document nested beyond [`PatchLimits::max_depth`] is a 422
/// instead of a stack overflow.
fn merge_docs<'a>(
    doc: ValueRef<'a>,
    patch: ValueRef<'a>,
    budget: usize,
    max: usize,
) -> Result<Map<'a>, PatchError> {
    let Some(inner) = budget.checked_sub(1) else {
        return Err(too_deep(max));
    };
    let mut out: Map<'a> = Vec::with_capacity(doc.len() + patch.len());
    let mut d = doc.object_entries().peekable();
    let mut p = patch.object_entries().peekable();
    loop {
        let step = match (d.peek(), p.peek()) {
            (None, None) => break,
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some((dk, _)), Some((pk, _))) => dk.cmp(pk),
        };
        match step {
            std::cmp::Ordering::Less => {
                if let Some((k, v)) = d.next() {
                    out.push((Cow::Borrowed(k), Ov::Ref(v)));
                }
            }
            std::cmp::Ordering::Greater => {
                if let Some((k, v)) = p.next().filter(|(_, v)| !v.is_null()) {
                    out.push((Cow::Borrowed(k), Ov::Pruned(v)));
                }
            }
            std::cmp::Ordering::Equal => {
                if let (Some((k, cur)), Some((_, pv))) = (d.next(), p.next()) {
                    if !pv.is_null() {
                        out.push((Cow::Borrowed(k), merge(cur, pv, inner, max)?));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// `merge(cur, patch)` for a member whose merged value has `budget` depth left.
fn merge<'a>(
    cur: ValueRef<'a>,
    patch: ValueRef<'a>,
    budget: usize,
    max: usize,
) -> Result<Ov<'a>, PatchError> {
    if cur.kind() != ValueKind::Object {
        return Ok(Ov::Pruned(patch));
    }
    if patch.kind() != ValueKind::Object {
        return Ok(Ov::Ref(patch));
    }
    merge_docs(cur, patch, budget, max).map(Ov::Obj)
}
