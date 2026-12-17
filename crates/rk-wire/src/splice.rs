//! Zero-decode `resourceVersion` splicing for canonical `k8s\0` protobuf envelopes.
//!
//! Used by `rk-apiserver`'s protobuf `GET` and `LIST` fast paths to stamp
//! `metadata.resourceVersion` (field 6 of `ObjectMeta`, field 1 of the object
//! body) directly from the stored [`MAGIC`] + `runtime.Unknown` envelope without
//! deserializing the object into Rust structs or re-encoding it.
//!
//! [`locate_protobuf_rv`] validates the canonical envelope shape and rejects any
//! mismatch (wrong `TypeMeta`, non-empty `contentEncoding`/`contentType`,
//! unknown envelope fields, missing or duplicate `ObjectMeta` / `resourceVersion`
//! fields, or truncated top-level framing) by returning `None` so callers cleanly
//! fall back to full decoding.

use crate::protobuf::{
    MAGIC, WT_LEN, WireVal, next_field, protobuf_len_field_size, read_varint_checked, varint_len,
    write_protobuf_envelope_header, write_protobuf_envelope_trailer,
    write_protobuf_len_field_prefix,
};

/// Protobuf field number of `metadata: ObjectMeta` on built-in Kubernetes objects.
const OBJECT_META_TAG: u32 = 1;
/// Protobuf field number of `resourceVersion: string` on `meta/v1.ObjectMeta`.
const RESOURCE_VERSION_TAG: u32 = 6;
/// Length of the fixed 4-byte `runtime.Unknown` trailer (`1a 00 22 00`).
const ENVELOPE_TRAILER_LEN: usize = 4;

/// Byte offsets of a single `ObjectMeta.resourceVersion` slot inside a canonical
/// `k8s\0` protobuf envelope.
///
/// Inner offsets (`meta_*` and `rv_*`) are relative to `envelope[raw_start..raw_end]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtoRvSpan {
    /// Start of `runtime.Unknown.raw` (field 2 payload) inside the envelope.
    raw_start: usize,
    /// End of `runtime.Unknown.raw` inside the envelope.
    raw_end: usize,
    /// Start of the `ObjectMeta` field key (`0x0a`) inside `raw`.
    meta_field_start: usize,
    /// Start of the `ObjectMeta` payload inside `raw`.
    meta_val_start: usize,
    /// End of the `ObjectMeta` payload inside `raw`.
    meta_val_end: usize,
    /// Start of the `resourceVersion` field key (`0x32`) inside `raw`.
    rv_field_start: usize,
    /// Start of the `resourceVersion` payload inside `raw`.
    rv_val_start: usize,
    /// End of the `resourceVersion` payload inside `raw`.
    rv_val_end: usize,
}

const _: () = assert!(core::mem::size_of::<ProtoRvSpan>() <= 64);

/// Exact encoded byte length of a `k8s\0` + `runtime.Unknown` envelope wrapping
/// a `body_len`-byte raw payload with empty `contentEncoding` and `contentType`.
#[must_use]
pub fn protobuf_envelope_len(api_version: &str, kind: &str, body_len: usize) -> usize {
    let tm_inner =
        protobuf_len_field_size(1, api_version.len()) + protobuf_len_field_size(2, kind.len());
    MAGIC.len()
        + protobuf_len_field_size(1, tm_inner)
        + protobuf_len_field_size(2, body_len)
        + ENVELOPE_TRAILER_LEN
}

/// Inspects a stored `k8s\0` protobuf envelope and returns the byte offsets of
/// its single `ObjectMeta` (tag 1) and single `resourceVersion` (tag 6) field.
///
/// Returns `None` if the envelope is not a canonical `k8s\0` `runtime.Unknown`
/// matching `(expected_api_version, expected_kind)` with empty
/// `contentEncoding`/`contentType`, or if `raw` does not contain cleanly framed
/// top-level fields with exactly one `ObjectMeta` and one `resourceVersion`.
/// In all `None` cases the caller should fall back to full decoding.
#[must_use]
pub fn locate_protobuf_rv(
    envelope: &[u8],
    expected_api_version: &str,
    expected_kind: &str,
) -> Option<ProtoRvSpan> {
    let env_body = envelope.strip_prefix(&MAGIC)?;
    let (raw_rel_start, raw_rel_end) =
        parse_canonical_unknown(env_body, expected_api_version, expected_kind)?;
    let raw_start = MAGIC.len() + raw_rel_start;
    let raw_end = MAGIC.len() + raw_rel_end;
    let raw = envelope.get(raw_start..raw_end)?;

    let (meta_field_start, meta_val_start, meta_val_end) =
        find_unique_len_field(raw, OBJECT_META_TAG)?;
    let meta = raw.get(meta_val_start..meta_val_end)?;
    let (rv_rel_field_start, rv_rel_val_start, rv_rel_val_end) =
        find_unique_len_field(meta, RESOURCE_VERSION_TAG)?;

    Some(ProtoRvSpan {
        raw_start,
        raw_end,
        meta_field_start,
        meta_val_start,
        meta_val_end,
        rv_field_start: meta_val_start + rv_rel_field_start,
        rv_val_start: meta_val_start + rv_rel_val_start,
        rv_val_end: meta_val_start + rv_rel_val_end,
    })
}

/// Validates `runtime.Unknown` (without `MAGIC`) and returns the `(start, end)`
/// byte range of its unique field-2 `raw` payload.
fn parse_canonical_unknown(
    body: &[u8],
    expected_api_version: &str,
    expected_kind: &str,
) -> Option<(usize, usize)> {
    let mut i = 0_usize;
    let mut expected_tag = 1_u32;
    let mut raw_range: Option<(usize, usize)> = None;

    while i < body.len() {
        let key = read_varint_checked(body, &mut i).ok()?;
        let tag = u32::try_from(key >> 3).ok()?;
        let wt = u8::try_from(key & 7).ok()?;
        if wt != WT_LEN || tag != expected_tag {
            return None;
        }
        let len = usize::try_from(read_varint_checked(body, &mut i).ok()?).ok()?;
        let val_start = i;
        let val_end = val_start.checked_add(len)?;
        let val = body.get(val_start..val_end)?;
        i = val_end;

        match tag {
            1 => {
                if !matches_type_meta(val, expected_api_version, expected_kind) {
                    return None;
                }
            }
            2 => raw_range = Some((val_start, val_end)),
            3 | 4 => {
                if !val.is_empty() {
                    return None;
                }
            }
            _ => return None,
        }
        expected_tag += 1;
    }

    if expected_tag != 5 {
        return None;
    }
    raw_range
}

fn matches_type_meta(body: &[u8], expected_api_version: &str, expected_kind: &str) -> bool {
    let mut i = 0_usize;
    let mut api_version: Option<&[u8]> = None;
    let mut kind: Option<&[u8]> = None;
    while i < body.len() {
        let Ok((tag, val)) = next_field(body, &mut i) else {
            return false;
        };
        let WireVal::Bytes(b) = val else {
            return false;
        };
        match tag {
            1 => {
                if api_version.is_some() {
                    return false;
                }
                api_version = Some(b);
            }
            2 => {
                if kind.is_some() {
                    return false;
                }
                kind = Some(b);
            }
            _ => return false,
        }
    }
    api_version == Some(expected_api_version.as_bytes()) && kind == Some(expected_kind.as_bytes())
}

/// Scans top-level fields of `body`, verifying well-formed framing and returning
/// `(field_start, val_start, val_end)` if `target_tag` appears **exactly once**
/// with wire type `WT_LEN`.
fn find_unique_len_field(body: &[u8], target_tag: u32) -> Option<(usize, usize, usize)> {
    let mut i = 0_usize;
    let mut found: Option<(usize, usize, usize)> = None;
    while i < body.len() {
        let field_start = i;
        let key = read_varint_checked(body, &mut i).ok()?;
        let tag = u32::try_from(key >> 3).ok()?;
        if tag == 0 {
            return None;
        }
        let wt = u8::try_from(key & 7).ok()?;
        match wt {
            0 => {
                if tag == target_tag {
                    return None;
                }
                let _ = read_varint_checked(body, &mut i).ok()?;
            }
            1 => {
                if tag == target_tag {
                    return None;
                }
                i = i.checked_add(8)?;
                if i > body.len() {
                    return None;
                }
            }
            2 => {
                let len = usize::try_from(read_varint_checked(body, &mut i).ok()?).ok()?;
                let val_start = i;
                let val_end = val_start.checked_add(len)?;
                if val_end > body.len() {
                    return None;
                }
                i = val_end;
                if tag == target_tag {
                    if found.is_some() {
                        return None;
                    }
                    found = Some((field_start, val_start, val_end));
                }
            }
            5 => {
                if tag == target_tag {
                    return None;
                }
                i = i.checked_add(4)?;
                if i > body.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    found
}

impl ProtoRvSpan {
    /// Returns `true` when the stored `resourceVersion` already equals `rv`
    /// byte-for-byte, enabling a zero-copy `GET` response.
    #[inline]
    #[must_use]
    pub fn rv_matches(&self, envelope: &[u8], rv: &[u8]) -> bool {
        let start = self.raw_start + self.rv_val_start;
        let end = self.raw_start + self.rv_val_end;
        envelope.get(start..end) == Some(rv)
    }

    #[inline]
    fn new_meta_val_len(&self, rv_len: usize) -> usize {
        let old_rv_field = self.rv_val_end - self.rv_field_start;
        let new_rv_field = 1 + varint_len(u64::try_from(rv_len).unwrap_or(u64::MAX)) + rv_len;
        let old_meta_val = self.meta_val_end - self.meta_val_start;
        old_meta_val - old_rv_field + new_rv_field
    }

    /// Exact byte length of the spliced object body (without `k8s\0` envelope)
    /// when `resourceVersion` is replaced with a `rv_len`-byte ASCII string.
    #[inline]
    #[must_use]
    pub fn new_body_len(&self, rv_len: usize) -> usize {
        let new_meta_val = self.new_meta_val_len(rv_len);
        let new_meta_field =
            1 + varint_len(u64::try_from(new_meta_val).unwrap_or(u64::MAX)) + new_meta_val;
        let old_meta_field = self.meta_val_end - self.meta_field_start;
        let old_raw_len = self.raw_end - self.raw_start;
        old_raw_len - old_meta_field + new_meta_field
    }

    /// Appends the spliced object body (no `k8s\0` envelope) to `out`.
    ///
    /// Writes exactly [`Self::new_body_len`]`(rv.len())` bytes when `envelope`
    /// is the same slice passed to [`locate_protobuf_rv`].
    pub fn write_body_spliced(&self, envelope: &[u8], rv: &[u8], out: &mut Vec<u8>) {
        let Some(raw) = envelope.get(self.raw_start..self.raw_end) else {
            return;
        };
        let new_meta_val = self.new_meta_val_len(rv.len());
        if let Some(prefix) = raw.get(..self.meta_field_start) {
            out.extend_from_slice(prefix);
        }
        write_protobuf_len_field_prefix(out, OBJECT_META_TAG, new_meta_val);
        if let Some(before_rv) = raw.get(self.meta_val_start..self.rv_field_start) {
            out.extend_from_slice(before_rv);
        }
        write_protobuf_len_field_prefix(out, RESOURCE_VERSION_TAG, rv.len());
        out.extend_from_slice(rv);
        if let Some(after_rv) = raw.get(self.rv_val_end..self.meta_val_end) {
            out.extend_from_slice(after_rv);
        }
        if let Some(suffix) = raw.get(self.meta_val_end..) {
            out.extend_from_slice(suffix);
        }
    }

    /// Appends a complete `k8s\0` + `runtime.Unknown` envelope containing the
    /// spliced object body to `out`.
    pub fn write_envelope_spliced(
        &self,
        envelope: &[u8],
        api_version: &str,
        kind: &str,
        rv: &[u8],
        out: &mut Vec<u8>,
    ) {
        let body_len = self.new_body_len(rv.len());
        write_protobuf_envelope_header(out, api_version, kind, body_len);
        self.write_body_spliced(envelope, rv, out);
        write_protobuf_envelope_trailer(out);
    }
}
