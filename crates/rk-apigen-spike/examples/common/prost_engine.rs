//! prost + serde codec for the comparison model: `k8s\0` envelope, protobuf via prost-derive,
//! JSON via serde-derive with [`GoFormatter`]. Written the way a prost user would (owned
//! decode, `encoded_len` recomputed per nesting level), with the envelope hand-written so the
//! object is encoded straight into the output buffer instead of via an intermediate `Vec`.

#![allow(dead_code)]

use prost::Message;
use prost::encoding::{WireType, encode_key, encode_varint};

use super::prost_model::{Pod, PodList};
use super::prost_support::{EnvelopeTypeMeta, GoFormatter, Unknown};

/// A decoded root object.
pub enum Obj {
    Pod(Box<Pod>),
    PodList(Box<PodList>),
}

impl Obj {
    fn type_meta(&mut self) -> (&mut Option<String>, &mut Option<String>) {
        match self {
            Obj::Pod(p) => (&mut p.kind, &mut p.api_version),
            Obj::PodList(l) => (&mut l.kind, &mut l.api_version),
        }
    }

    /// JSON `"kind": ""` is omitted by Go (omitempty); keep it as `None`.
    fn normalize(mut self) -> Self {
        let (k, a) = self.type_meta();
        if k.as_deref() == Some("") {
            *k = None;
        }
        if a.as_deref() == Some("") {
            *a = None;
        }
        self
    }
}

pub fn decode_pb(data: &[u8]) -> Result<Obj, String> {
    let body = data.strip_prefix(b"k8s\0").ok_or("missing k8s\\0 magic")?;
    let u = Unknown::decode(body).map_err(|e| e.to_string())?;
    if u.type_meta.kind.is_empty() {
        return Err("envelope has no kind".into());
    }
    let mut obj = match u.type_meta.kind.as_str() {
        "PodList" => Obj::PodList(Box::new(
            PodList::decode(u.raw.as_slice()).map_err(|e| e.to_string())?,
        )),
        _ => Obj::Pod(Box::new(
            Pod::decode(u.raw.as_slice()).map_err(|e| e.to_string())?,
        )),
    };
    let (k, a) = obj.type_meta();
    *k = Some(u.type_meta.kind);
    *a = Some(u.type_meta.api_version);
    Ok(obj.normalize())
}

pub fn encode_pb(obj: &mut Obj, out: &mut Vec<u8>) {
    // The JSON-only TypeMeta lives on reserved tags; lift it out so prost does not emit it.
    let (k, a) = obj.type_meta();
    let tm = EnvelopeTypeMeta {
        kind: k.take().unwrap_or_default(),
        api_version: a.take().unwrap_or_default(),
    };
    out.extend_from_slice(b"k8s\0");
    prost::encoding::message::encode(1, &tm, out);
    match obj {
        Obj::Pod(p) => prost::encoding::message::encode(2, p.as_ref(), out),
        Obj::PodList(l) => prost::encoding::message::encode(2, l.as_ref(), out),
    }
    for tag in [3, 4] {
        encode_key(tag, WireType::LengthDelimited, out);
        encode_varint(0, out);
    }
    let (k, a) = obj.type_meta();
    *k = (!tm.kind.is_empty()).then_some(tm.kind);
    *a = (!tm.api_version.is_empty()).then_some(tm.api_version);
}

pub fn decode_json(data: &[u8], list: bool) -> Result<Obj, String> {
    let obj = if list {
        Obj::PodList(Box::new(
            serde_json::from_slice(data).map_err(|e| e.to_string())?,
        ))
    } else {
        Obj::Pod(Box::new(
            serde_json::from_slice(data).map_err(|e| e.to_string())?,
        ))
    };
    Ok(obj.normalize())
}

/// Wire JSON, terminated by `\n` like upstream's `json.Encoder` (and the FieldDesc engine).
pub fn encode_json(obj: &Obj, out: &mut Vec<u8>) -> Result<(), String> {
    let mut ser = serde_json::Serializer::with_formatter(&mut *out, GoFormatter);
    match obj {
        Obj::Pod(p) => serde::Serialize::serialize(p.as_ref(), &mut ser),
        Obj::PodList(l) => serde::Serialize::serialize(l.as_ref(), &mut ser),
    }
    .map_err(|e| e.to_string())?;
    out.push(b'\n');
    Ok(())
}
