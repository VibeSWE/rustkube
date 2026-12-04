//! Hand-written support for the prost + serde comparison model (`prost_model.rs`).
//!
//! This is the "bolted-on quirks" half of ADR-003 Option A: apimachinery's well-known types
//! need custom protobuf *and* custom JSON impls under prost/serde, and Go's HTML-safe
//! `encoding/json` escaping needs a custom `serde_json` formatter. Each item below names the
//! upstream behaviour it reproduces; anything not reproduced shows up as a byte-exact miss in
//! `bench_codec`.

#![allow(missing_docs, dead_code)]

use std::fmt;
use std::io;

use prost::bytes::{Buf, BufMut};
use prost::encoding::{
    DecodeContext, WireType, encode_key, encode_varint, int32, int64, skip_field, string,
};
use serde::de::{self, Deserializer, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use rk_apigen_spike::model;

pub fn is_false(b: &bool) -> bool {
    !*b
}

pub fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

pub fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

// ---------------------------------------------------------------------------------------------
// metav1.Time: protobuf is `{seconds=1, nanos=2}` with nanos always written as 0 and ignored on
// decode; the zero time is an empty message. JSON is RFC 3339 seconds or `null` when zero.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time {
    pub secs: i64,
    pub nanos: i32,
}

impl Default for Time {
    fn default() -> Self {
        let z = model::Time::ZERO;
        Self {
            secs: z.secs,
            nanos: z.nanos,
        }
    }
}

impl Time {
    pub fn is_zero(&self) -> bool {
        *self == Self::default()
    }
}

impl prost::Message for Time {
    fn encode_raw(&self, buf: &mut impl BufMut) {
        if !self.is_zero() {
            int64::encode(1, &self.secs, buf);
            int32::encode(2, &0, buf);
        }
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), prost::DecodeError> {
        // Go decodes a non-empty Timestamp as `time.Unix(p.Seconds, 0)`; a message carrying
        // only `nanos` would therefore be the Unix epoch, which this impl does not model.
        match tag {
            1 => int64::merge(wire_type, &mut self.secs, buf, ctx),
            2 => {
                let mut ignored = 0;
                int32::merge(wire_type, &mut ignored, buf, ctx)
            }
            _ => skip_field(wire_type, tag, buf, ctx),
        }
    }

    fn encoded_len(&self) -> usize {
        if self.is_zero() {
            0
        } else {
            int64::encoded_len(1, &self.secs) + int32::encoded_len(2, &0)
        }
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

impl Serialize for Time {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.is_zero() {
            return s.serialize_unit();
        }
        let mut out = Vec::with_capacity(20);
        rk_apigen_spike::time::format_rfc3339(
            &model::Time {
                secs: self.secs,
                nanos: self.nanos,
            },
            &mut out,
        );
        s.serialize_str(std::str::from_utf8(&out).map_err(serde::ser::Error::custom)?)
    }
}

impl<'de> Deserialize<'de> for Time {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Time;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 timestamp or null")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Time, E> {
                Ok(Time::default())
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Time, E> {
                rk_apigen_spike::time::parse_rfc3339(v.as_bytes())
                    .map(|t| Time {
                        secs: t.secs,
                        nanos: t.nanos,
                    })
                    .ok_or_else(|| E::custom(format!("invalid time {v:?}")))
            }
        }
        d.deserialize_any(V)
    }
}

// ---------------------------------------------------------------------------------------------
// resource.Quantity: protobuf `{string=1}` always written (zero value as "0"); JSON string.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Quantity(pub String);

impl Quantity {
    fn as_str(&self) -> &str {
        if self.0.is_empty() { "0" } else { &self.0 }
    }
}

impl prost::Message for Quantity {
    fn encode_raw(&self, buf: &mut impl BufMut) {
        let v = self.as_str().as_bytes();
        encode_key(1, WireType::LengthDelimited, buf);
        encode_varint(v.len() as u64, buf);
        buf.put_slice(v);
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), prost::DecodeError> {
        match tag {
            1 => {
                string::merge(wire_type, &mut self.0, buf, ctx)?;
                // prost has no supported way to build a custom decode error (`new` is deprecated).
                #[allow(deprecated)]
                if model::Quantity::is_valid(&self.0) {
                    Ok(())
                } else {
                    Err(prost::DecodeError::new("invalid quantity"))
                }
            }
            _ => skip_field(wire_type, tag, buf, ctx),
        }
    }

    fn encoded_len(&self) -> usize {
        let n = self.as_str().len();
        1 + prost::encoding::encoded_len_varint(n as u64) + n
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}

impl Serialize for Quantity {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Quantity {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Quantity;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a quantity")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Quantity, E> {
                Ok(Quantity::default())
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Quantity, E> {
                let v = v.trim();
                if model::Quantity::is_valid(v) {
                    Ok(Quantity(v.to_owned()))
                } else {
                    Err(E::custom("quantities must match the regular expression"))
                }
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Quantity, E> {
                Ok(Quantity(v.to_string()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Quantity, E> {
                Ok(Quantity(v.to_string()))
            }
        }
        d.deserialize_any(V)
    }
}

// ---------------------------------------------------------------------------------------------
// intstr.IntOrString: protobuf {type=1, intVal=2, strVal=3} always written; JSON int or string.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, PartialEq, prost::Message)]
pub struct IntOrString {
    #[prost(int64, required, tag = "1")]
    pub type_: i64,
    #[prost(int32, required, tag = "2")]
    pub int_val: i32,
    #[prost(string, required, tag = "3")]
    pub str_val: String,
}

impl Serialize for IntOrString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.type_ {
            0 => s.serialize_i32(self.int_val),
            1 => s.serialize_str(&self.str_val),
            _ => Err(serde::ser::Error::custom("impossible IntOrString.Type")),
        }
    }
}

impl<'de> Deserialize<'de> for IntOrString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = IntOrString;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an int32 or a string")
            }
            fn visit_unit<E: de::Error>(self) -> Result<IntOrString, E> {
                Ok(IntOrString::default())
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<IntOrString, E> {
                Ok(IntOrString {
                    type_: 1,
                    int_val: 0,
                    str_val: v.to_owned(),
                })
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<IntOrString, E> {
                let v = i32::try_from(v).map_err(E::custom)?;
                Ok(IntOrString {
                    type_: 0,
                    int_val: v,
                    str_val: String::new(),
                })
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<IntOrString, E> {
                let v = i32::try_from(v).map_err(E::custom)?;
                Ok(IntOrString {
                    type_: 0,
                    int_val: v,
                    str_val: String::new(),
                })
            }
        }
        d.deserialize_any(V)
    }
}

// ---------------------------------------------------------------------------------------------
// metav1.FieldsV1: protobuf `Raw` bytes (=1, only when non-nil); JSON is the raw bytes, which
// Go's encoder compacts and HTML-escapes (done in `GoFormatter::write_raw_fragment`).
// ---------------------------------------------------------------------------------------------

#[derive(Clone, PartialEq, prost::Message)]
pub struct FieldsV1 {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub raw: Option<Vec<u8>>,
}

impl Serialize for FieldsV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match &self.raw {
            None => s.serialize_unit(),
            Some(raw) => {
                let raw = String::from_utf8(raw.clone()).map_err(serde::ser::Error::custom)?;
                serde_json::value::RawValue::from_string(raw)
                    .map_err(serde::ser::Error::custom)?
                    .serialize(s)
            }
        }
    }
}

impl<'de> Deserialize<'de> for FieldsV1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
        let raw = raw.get();
        Ok(FieldsV1 {
            raw: (raw != "null").then(|| raw.as_bytes().to_vec()),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// runtime.Unknown envelope (`k8s\0` + Unknown{typeMeta, raw, contentEncoding, contentType}).
// ---------------------------------------------------------------------------------------------

#[derive(Clone, PartialEq, prost::Message)]
pub struct EnvelopeTypeMeta {
    #[prost(string, required, tag = "1")]
    pub api_version: String,
    #[prost(string, required, tag = "2")]
    pub kind: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Unknown {
    #[prost(message, required, tag = "1")]
    pub type_meta: EnvelopeTypeMeta,
    #[prost(bytes = "vec", required, tag = "2")]
    pub raw: Vec<u8>,
    #[prost(string, required, tag = "3")]
    pub content_encoding: String,
    #[prost(string, required, tag = "4")]
    pub content_type: String,
}

// ---------------------------------------------------------------------------------------------
// Go encoding/json string escaping: HTML-safe (`<`, `>`, `&` as <..), U+2028/U+2029
// escaped; serde_json already writes \b \f \n \r \t and lowercase \u00XX for other controls.
// ---------------------------------------------------------------------------------------------

pub struct GoFormatter;

impl serde_json::ser::Formatter for GoFormatter {
    fn write_string_fragment<W: ?Sized + io::Write>(
        &mut self,
        w: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        let b = fragment.as_bytes();
        let mut start = 0;
        let mut i = 0;
        while i < b.len() {
            let esc: Option<&[u8]> = match b[i] {
                b'<' => Some(b"\\u003c"),
                b'>' => Some(b"\\u003e"),
                b'&' => Some(b"\\u0026"),
                0xE2 if b.get(i + 1) == Some(&0x80)
                    && matches!(b.get(i + 2), Some(0xA8 | 0xA9)) =>
                {
                    Some(if b[i + 2] == 0xA8 {
                        b"\\u2028"
                    } else {
                        b"\\u2029"
                    })
                }
                _ => None,
            };
            if let Some(e) = esc {
                w.write_all(&b[start..i])?;
                w.write_all(e)?;
                i += if b[i] == 0xE2 { 3 } else { 1 };
                start = i;
            } else {
                i += 1;
            }
        }
        w.write_all(&b[start..])
    }

    fn write_raw_fragment<W: ?Sized + io::Write>(
        &mut self,
        w: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        let mut out = Vec::with_capacity(fragment.len());
        rk_apigen_spike::json::compact(fragment.as_bytes(), &mut out, &mut Vec::new())
            .map_err(|e| io::Error::other(e.to_string()))?;
        w.write_all(&out)
    }
}
