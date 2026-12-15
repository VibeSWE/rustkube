//! `PartialObjectMetadata` / `PartialObjectMetadataList` projections
//! (`Accept: ...;as=PartialObjectMetadata[List];g=meta.k8s.io;v=v1`).
//!
//! Mirrors the apiserver's `asPartialObjectMetadata(List)`: the object's
//! `metadata` under `kind: PartialObjectMetadata` / `apiVersion:
//! meta.k8s.io/<v>`; for lists the list's `metadata` plus one partial per item
//! (each item carrying its own `kind` / `apiVersion`, `items: null` when the
//! list is empty). Only the `metadata` field of each object is visited:
//! `spec` / `status` are never cloned or walked. The `encode_*` functions
//! stream the projection straight into the output buffer without
//! materialising it (zero allocations into a warmed buffer); the `to_*`
//! functions build the typed value (cloning only `ObjectMeta`).

use std::any::Any;
use std::collections::BTreeMap;

use rk_api_meta::schema::{FieldVisitor, Message, MsgId, Value, ValueVisitor, WellKnown};
use rk_api_meta::{
    ListMeta, ObjectMeta, PartialObjectMetadata, PartialObjectMetadataList, TypeMeta,
};

use crate::error::{WireError, WireErrorKind, err};
use crate::json::{JsonWriter, no_schema, write_key};
use crate::media::MetaVersion;
use crate::protobuf::{
    PbBackWriter, PbSizer, WT_LEN, write_envelope_header, write_envelope_trailer,
};

/// `kind` of a single projection.
pub const PARTIAL_KIND: &str = "PartialObjectMetadata";
/// `kind` of a list projection.
pub const PARTIAL_LIST_KIND: &str = "PartialObjectMetadataList";

#[cold]
#[inline(never)]
fn no_metadata(name: &str, what: &str) -> WireError {
    err(
        WireErrorKind::NotAcceptable,
        format!("{name} has no {what}; it cannot be served as PartialObjectMetadata"),
    )
}

/// Index of the field named `name` holding message `msg` (or any message
/// list when `msg` is `None`).
fn field_of<M: Message>(name: &str, msg: Option<MsgId>, what: &str) -> Result<u8, WireError> {
    let schema = M::schema().ok_or_else(|| no_schema(M::MSG))?;
    (0..schema.fields.len())
        .find(|&i| {
            schema.json_name(i) == Some(name)
                && schema
                    .fields
                    .get(i)
                    .is_some_and(|f| msg.is_none_or(|id| f.msg == id))
        })
        .and_then(|i| u8::try_from(i).ok())
        .ok_or_else(|| no_metadata(schema.name, what))
}

/// Index of `M`'s `metadata: ObjectMeta` field.
pub(crate) fn object_meta_field<M: Message>() -> Result<u8, WireError> {
    field_of::<M>("metadata", Some(ObjectMeta::MSG), "ObjectMeta")
}

/// Scalar / container methods of a [`ValueVisitor`] that only reacts to
/// messages, lists and options.
macro_rules! ignore_scalars {
    () => {
        fn bool(&mut self, _: bool) {}
        fn i32(&mut self, _: i32) {}
        fn i64(&mut self, _: i64) {}
        fn u32(&mut self, _: u32) {}
        fn u64(&mut self, _: u64) {}
        fn f64(&mut self, _: f64) {}
        fn str(&mut self, _: &str) {}
        fn bytes(&mut self, _: &[u8]) {}
        fn well_known<W: WellKnown>(&mut self, _: &W) {}
        fn map<T: Value + Default>(&mut self, _: &BTreeMap<String, T>) {}
    };
}

// ===========================================================================
// Typed projections.
// ===========================================================================

/// Clones the visited value when it is a `T`.
struct CloneAs<T>(Option<T>);

impl<T: Clone + 'static> FieldVisitor for CloneAs<T> {
    fn field<V: Value>(&mut self, _idx: u8, value: &V) {
        if let Some(v) = (value as &dyn Any).downcast_ref::<T>() {
            self.0 = Some(v.clone());
        }
    }
}

fn partial_type_meta(version: MetaVersion, kind: &str) -> TypeMeta {
    TypeMeta::new(version.api_version(), kind)
}

/// `asPartialObjectMetadata(obj)`.
pub fn to_partial<M: Message>(
    obj: &M,
    version: MetaVersion,
) -> Result<PartialObjectMetadata, WireError> {
    let idx = object_meta_field::<M>()?;
    let mut c = CloneAs::<ObjectMeta>(None);
    obj.visit_field(idx, &mut c);
    Ok(PartialObjectMetadata {
        type_meta: partial_type_meta(version, PARTIAL_KIND),
        metadata: c.0.unwrap_or_default(),
    })
}

/// Collects one partial per list item.
struct ItemsClone {
    version: MetaVersion,
    items: Vec<PartialObjectMetadata>,
    err: Option<WireError>,
}

impl FieldVisitor for ItemsClone {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        value.accept(self);
    }
}

impl ValueVisitor for ItemsClone {
    ignore_scalars!();
    fn message<M: Message>(&mut self, v: &M) {
        match to_partial(v, self.version) {
            Ok(p) => self.items.push(p),
            Err(e) => self.err = Some(e),
        }
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        if let Some(v) = v {
            v.accept(self);
        }
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        v.iter().for_each(|item| item.accept(self));
    }
}

/// `asPartialObjectMetadataList(list)`.
pub fn to_partial_list<L: Message>(
    list: &L,
    version: MetaVersion,
) -> Result<PartialObjectMetadataList, WireError> {
    let meta_idx = field_of::<L>("metadata", Some(ListMeta::MSG), "ListMeta")?;
    let items_idx = field_of::<L>("items", None, "items")?;
    let mut lm = CloneAs::<ListMeta>(None);
    list.visit_field(meta_idx, &mut lm);
    let mut items = ItemsClone {
        version,
        items: Vec::new(),
        err: None,
    };
    list.visit_field(items_idx, &mut items);
    if let Some(e) = items.err {
        return Err(e);
    }
    Ok(PartialObjectMetadataList {
        type_meta: partial_type_meta(version, PARTIAL_LIST_KIND),
        metadata: lm.0.unwrap_or_default(),
        items: (!items.items.is_empty()).then_some(items.items),
    })
}

// ===========================================================================
// Streaming JSON.
// ===========================================================================

/// Writes the visited field's value as JSON.
struct JsonValue<'w, 'o>(&'w mut JsonWriter<'o>);

impl FieldVisitor for JsonValue<'_, '_> {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        value.accept(self.0);
    }
}

fn write_type_meta(out: &mut Vec<u8>, version: MetaVersion, kind: &str) {
    out.extend_from_slice(b"{\"kind\":\"");
    out.extend_from_slice(kind.as_bytes());
    out.extend_from_slice(b"\",\"apiVersion\":\"");
    out.extend_from_slice(version.api_version().as_bytes());
    out.push(b'"');
}

/// One partial object (`idx` = its `metadata` field).
fn partial_json<M: Message>(w: &mut JsonWriter<'_>, obj: &M, idx: u8, version: MetaVersion) {
    write_type_meta(w.out, version, PARTIAL_KIND);
    write_key(w.out, "metadata", &mut false);
    obj.visit_field(idx, &mut JsonValue(w));
    w.out.push(b'}');
}

/// `json.Marshal(asPartialObjectMetadata(obj))` appended to `out`.
pub fn encode_partial_json<M: Message>(
    obj: &M,
    version: MetaVersion,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    let idx = object_meta_field::<M>()?;
    let mut w = JsonWriter::new(out);
    partial_json(&mut w, obj, idx, version);
    w.finish()
}

/// Streams list items as partial objects.
struct ItemsJson<'w, 'o> {
    w: &'w mut JsonWriter<'o>,
    version: MetaVersion,
    err: Option<WireError>,
}

impl FieldVisitor for ItemsJson<'_, '_> {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        value.accept(self);
    }
}

impl ValueVisitor for ItemsJson<'_, '_> {
    ignore_scalars!();
    fn message<M: Message>(&mut self, v: &M) {
        match object_meta_field::<M>() {
            Ok(idx) => partial_json(self.w, v, idx, self.version),
            Err(e) => self.err = Some(e),
        }
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        match v {
            Some(v) => v.accept(self),
            None => self.w.out.extend_from_slice(b"null"),
        }
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        if v.is_empty() {
            self.w.out.extend_from_slice(b"null");
            return;
        }
        self.w.out.push(b'[');
        for (i, item) in v.iter().enumerate() {
            if i > 0 {
                self.w.out.push(b',');
            }
            item.accept(self);
        }
        self.w.out.push(b']');
    }
}

/// `json.Marshal(asPartialObjectMetadataList(list))` appended to `out`.
pub fn encode_partial_list_json<L: Message>(
    list: &L,
    version: MetaVersion,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    let meta_idx = field_of::<L>("metadata", Some(ListMeta::MSG), "ListMeta")?;
    let items_idx = field_of::<L>("items", None, "items")?;
    let mut w = JsonWriter::new(out);
    write_type_meta(w.out, version, PARTIAL_LIST_KIND);
    write_key(w.out, "metadata", &mut false);
    list.visit_field(meta_idx, &mut JsonValue(&mut w));
    write_key(w.out, "items", &mut false);
    let mut items = ItemsJson {
        w: &mut w,
        version,
        err: None,
    };
    list.visit_field(items_idx, &mut items);
    if let Some(e) = items.err {
        return Err(e);
    }
    w.out.push(b'}');
    w.finish()
}

// ===========================================================================
// Streaming protobuf.
// ===========================================================================

/// `k8s\0` envelope of `asPartialObjectMetadata(obj)` appended to `out`.
pub fn encode_partial_protobuf<M: Message>(
    obj: &M,
    version: MetaVersion,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    let idx = object_meta_field::<M>()?;
    let mut s = PbSizer::new();
    s.set_tag(1);
    obj.visit_field(idx, &mut s);
    let body_len = s.finish()?;
    write_envelope_header(out, version.api_version(), PARTIAL_KIND, body_len);
    let start = out.len();
    let end = start + body_len;
    out.resize(end, 0);
    let mut w = PbBackWriter::new(out, end);
    w.set_tag(1);
    obj.visit_field(idx, &mut w);
    w.finish()?;
    write_envelope_trailer(out);
    Ok(())
}

/// `PartialObjectMetadataList` protobuf field numbers of one `meta.k8s.io`
/// version: `(metadata, items)`.
///
/// `meta/v1` declares `metadata = 1, items = 2`, but `meta/v1beta1`
/// (`apimachinery@v0.37.3/pkg/apis/meta/v1beta1/types.go:58`) declares
/// `items = 1, metadata = 2`; gogo writes fields in ascending tag order, so
/// `v1beta1` bodies start with the items.
#[must_use]
pub const fn partial_list_tags(version: MetaVersion) -> (u32, u32) {
    match version {
        MetaVersion::V1 => (1, 2),
        MetaVersion::V1Beta1 => (2, 1),
    }
}

/// Sizes list items as `items` (tag `tag`) partial bodies.
struct ItemsProtoSizer<'s> {
    s: &'s mut PbSizer,
    tag: u32,
    err: Option<WireError>,
}

impl FieldVisitor for ItemsProtoSizer<'_> {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        value.accept(self);
    }
}

impl ValueVisitor for ItemsProtoSizer<'_> {
    ignore_scalars!();
    fn message<M: Message>(&mut self, v: &M) {
        let idx = match object_meta_field::<M>() {
            Ok(idx) => idx,
            Err(e) => return self.err = Some(e),
        };
        let mut inner = PbSizer::new();
        inner.set_tag(1);
        v.visit_field(idx, &mut inner);
        match inner.finish() {
            Ok(n) => {
                let klen =
                    crate::protobuf::varint_len((u64::from(self.tag) << 3) | u64::from(WT_LEN));
                let vlen = crate::protobuf::varint_len(u64::try_from(n).unwrap_or(u64::MAX));
                self.s.add_len(klen + vlen + n);
            }
            Err(e) => self.err = Some(e),
        }
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        if let Some(v) = v {
            v.accept(self);
        }
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        v.iter().for_each(|item| item.accept(self));
    }
}

/// Streams list items backwards as `items` (tag `tag`) partial bodies.
struct ItemsProtoBack<'w, 'o> {
    w: &'w mut PbBackWriter<'o>,
    tag: u32,
    err: Option<WireError>,
}

impl FieldVisitor for ItemsProtoBack<'_, '_> {
    fn field<T: Value>(&mut self, _idx: u8, value: &T) {
        value.accept(self);
    }
}

impl ValueVisitor for ItemsProtoBack<'_, '_> {
    ignore_scalars!();
    fn message<M: Message>(&mut self, v: &M) {
        let idx = match object_meta_field::<M>() {
            Ok(idx) => idx,
            Err(e) => return self.err = Some(e),
        };
        let item_end = self.w.pos();
        self.w.set_tag(1);
        v.visit_field(idx, self.w);
        let item_len = item_end.saturating_sub(self.w.pos());
        self.w
            .put_varint_back(u64::try_from(item_len).unwrap_or(u64::MAX));
        self.w.put_key_back(self.tag, WT_LEN);
    }
    fn option<T: Value + Default>(&mut self, v: Option<&T>) {
        if let Some(v) = v {
            v.accept(self);
        }
    }
    fn list<T: Value + Default>(&mut self, v: &[T]) {
        v.iter().rev().for_each(|item| item.accept(self));
    }
}

/// `k8s\0` envelope of `asPartialObjectMetadataList(list)` appended to `out`.
pub fn encode_partial_list_protobuf<L: Message>(
    list: &L,
    version: MetaVersion,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    let meta_idx = field_of::<L>("metadata", Some(ListMeta::MSG), "ListMeta")?;
    let items_idx = field_of::<L>("items", None, "items")?;
    let (meta_tag, items_tag) = partial_list_tags(version);

    let mut s = PbSizer::new();
    s.set_tag(meta_tag);
    list.visit_field(meta_idx, &mut s);
    let mut items_s = ItemsProtoSizer {
        s: &mut s,
        tag: items_tag,
        err: None,
    };
    list.visit_field(items_idx, &mut items_s);
    if let Some(e) = items_s.err {
        return Err(e);
    }
    let body_len = s.finish()?;

    write_envelope_header(out, version.api_version(), PARTIAL_LIST_KIND, body_len);
    let start = out.len();
    let end = start + body_len;
    out.resize(end, 0);
    let mut w = PbBackWriter::new(out, end);
    // Write fields in descending tag order (exact reverse of gogo ascending order).
    if meta_tag > items_tag {
        w.set_tag(meta_tag);
        list.visit_field(meta_idx, &mut w);
    }
    let mut items = ItemsProtoBack {
        w: &mut w,
        tag: items_tag,
        err: None,
    };
    list.visit_field(items_idx, &mut items);
    if let Some(e) = items.err {
        return Err(e);
    }
    if meta_tag < items_tag {
        w.set_tag(meta_tag);
        list.visit_field(meta_idx, &mut w);
    }
    w.finish()?;
    write_envelope_trailer(out);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{DecodeOptions, encode_json};
    use crate::protobuf::decode_protobuf;
    use rk_api_meta::Status;

    #[test]
    fn status_has_no_object_meta() {
        let s = Status::default();
        assert_eq!(
            to_partial(&s, MetaVersion::V1).unwrap_err().kind(),
            WireErrorKind::NotAcceptable
        );
    }

    #[test]
    fn partial_of_partial_list_round_trips() {
        let item = PartialObjectMetadata {
            type_meta: TypeMeta::new("v1", "Pod"),
            metadata: ObjectMeta {
                name: "a".into(),
                ..ObjectMeta::default()
            },
        };
        let list = PartialObjectMetadataList {
            metadata: ListMeta {
                resource_version: "7".into(),
                ..ListMeta::default()
            },
            items: Some(vec![item.clone(), item]),
            ..PartialObjectMetadataList::default()
        };
        let typed = to_partial_list(&list, MetaVersion::V1).unwrap();
        let mut a = Vec::new();
        encode_json(&typed, &mut a).unwrap();
        let mut b = Vec::new();
        encode_partial_list_json(&list, MetaVersion::V1, &mut b).unwrap();
        assert_eq!(String::from_utf8(a).unwrap(), String::from_utf8(b).unwrap());
        let mut p = Vec::new();
        encode_partial_list_protobuf(&list, MetaVersion::V1, &mut p).unwrap();
        let back: PartialObjectMetadataList =
            decode_protobuf(&p, &DecodeOptions::default()).unwrap();
        assert_eq!(back.items.as_ref().map(Vec::len), Some(2));
        assert_eq!(back.type_meta.kind, PARTIAL_LIST_KIND);
        assert_eq!(back.metadata.resource_version, "7");
    }

    /// `meta/v1` writes `metadata = 1` then `items = 2`; `meta/v1beta1`
    /// writes `items = 1` then `metadata = 2` (ascending tag order).
    #[test]
    fn v1beta1_list_field_numbers_are_reversed() {
        use crate::protobuf::{next_field, parse_unknown};
        let item = PartialObjectMetadata {
            type_meta: TypeMeta::new("v1", "Pod"),
            metadata: ObjectMeta {
                name: "a".into(),
                ..ObjectMeta::default()
            },
        };
        let list = PartialObjectMetadataList {
            metadata: ListMeta {
                resource_version: "7".into(),
                ..ListMeta::default()
            },
            items: Some(vec![item.clone(), item]),
            ..PartialObjectMetadataList::default()
        };
        let tags = |version| {
            let mut p = Vec::new();
            encode_partial_list_protobuf(&list, version, &mut p).unwrap();
            let raw = parse_unknown(&p).unwrap().raw;
            let mut i = 0;
            let mut tags = Vec::new();
            while i < raw.len() {
                tags.push(next_field(raw, &mut i).unwrap().0);
            }
            tags
        };
        assert_eq!(tags(MetaVersion::V1), [1, 2, 2]);
        assert_eq!(tags(MetaVersion::V1Beta1), [1, 1, 2]);
        assert_eq!(partial_list_tags(MetaVersion::V1), (1, 2));
        assert_eq!(partial_list_tags(MetaVersion::V1Beta1), (2, 1));
        // The v1beta1 metadata (tag 2) still carries the list resourceVersion.
        let mut p = Vec::new();
        encode_partial_list_protobuf(&list, MetaVersion::V1Beta1, &mut p).unwrap();
        let u = parse_unknown(&p).unwrap();
        assert_eq!(u.api_version, "meta.k8s.io/v1beta1");
        let mut i = 0;
        let mut last = None;
        while i < u.raw.len() {
            last = Some(next_field(u.raw, &mut i).unwrap());
        }
        let Some((2, crate::protobuf::WireVal::Bytes(meta))) = last else {
            panic!("metadata must be the last field");
        };
        let lm: ListMeta =
            crate::protobuf::decode_protobuf_body(meta, &DecodeOptions::default()).unwrap();
        assert_eq!(lm.resource_version, "7");
    }
}
