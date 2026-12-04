//! Opaque payload wrappers: `metav1.FieldsV1`, `runtime.RawExtension` and the
//! `interface{}` cells of `metav1.TableRow`.

use std::fmt;

use super::cbor;
use super::error::{Error, ErrorKind, err};
use super::json;
use super::pb;

#[cold]
#[inline(never)]
fn invalid(what: &'static str) -> Error {
    err(ErrorKind::Json, what)
}

/// `[]byte` field 1 read with gogo semantics: `Raw = append(Raw[:0], b...)`,
/// never nil once present.
fn read_raw_field(body: &[u8], raw: &mut Option<Vec<u8>>) -> Result<(), Error> {
    pb::fields(body, |tag, wt, i| match tag {
        1 => {
            pb::expect(wt, pb::WT_LEN)?;
            let b = pb::read_len(body, i)?;
            let v = raw.get_or_insert_with(Vec::new);
            v.clear();
            v.extend_from_slice(b);
            Ok(())
        }
        _ => pb::skip_field(body, i, wt),
    })
}

macro_rules! raw_bytes_type {
    ($(#[$doc:meta])* $name:ident, $go:literal) => {
        $(#[$doc])*
        #[derive(Clone, Default, PartialEq, Eq, Hash)]
        pub struct $name {
            raw: Option<Vec<u8>>,
        }

        const _: () = assert!(core::mem::size_of::<$name>() <= 24);

        impl $name {
            /// Wraps raw bytes (normally one JSON value).
            #[must_use]
            pub fn new(raw: Vec<u8>) -> Self {
                Self { raw: Some(raw) }
            }

            /// The raw bytes (`None` = Go `nil`).
            #[must_use]
            pub fn raw(&self) -> Option<&[u8]> {
                self.raw.as_deref()
            }

            /// Takes the raw bytes out.
            #[must_use]
            pub fn into_raw(self) -> Option<Vec<u8>> {
                self.raw
            }

            /// True when `Raw` is nil.
            #[must_use]
            pub fn is_zero(&self) -> bool {
                self.raw.is_none()
            }

            #[doc = concat!("`", $go, ".MarshalJSON` through `json.Marshal`: `null` for nil; a payload")]
            /// with the self-described CBOR prefix `d9 d9 f7` is transcoded to
            /// JSON (see the `cbor` module for the accepted subset); anything else
            /// is validated and compacted with HTML escaping (an empty or invalid
            /// payload is an error, as upstream's "unrecognized content type").
            pub fn write_json(&self, out: &mut Vec<u8>) -> Result<(), Error> {
                match &self.raw {
                    None => {
                        out.extend_from_slice(b"null");
                        Ok(())
                    }
                    Some(r) if r.starts_with(CBOR_SELF_DESCRIBED) => {
                        cbor::to_json(r, cbor::Top::Any, out)
                    }
                    Some(r) => json::compact(r, out),
                }
            }

            #[doc = concat!("`", $go, ".UnmarshalJSON(raw)`: `null` leaves the value unchanged,")]
            /// anything else is stored verbatim (it must be valid JSON).
            pub fn read_json(&mut self, raw: &[u8]) -> Result<(), Error> {
                if raw == b"null" {
                    return Ok(());
                }
                if !json::valid(raw) {
                    return Err(invalid("invalid JSON in raw value"));
                }
                let v = self.raw.get_or_insert_with(Vec::new);
                v.clear();
                v.extend_from_slice(raw);
                Ok(())
            }

            /// Size of the protobuf body (`bytes raw = 1` when non-nil).
            #[must_use]
            pub fn proto_len(&self) -> usize {
                self.raw.as_ref().map_or(0, |r| pb::bytes_len(r.len()))
            }

            #[doc = concat!("`", $go, ".Marshal`: field 1 when `Raw` is non-nil.")]
            pub fn write_proto(&self, out: &mut Vec<u8>) {
                if let Some(r) = &self.raw {
                    pb::put_bytes(out, 0x0a, r);
                }
            }

            #[doc = concat!("`", $go, ".Unmarshal` (merging; field 1 replaces `Raw`).")]
            pub fn read_proto(&mut self, body: &[u8]) -> Result<(), Error> {
                read_raw_field(body, &mut self.raw)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match &self.raw {
                    None => write!(f, concat!(stringify!($name), "(nil)")),
                    Some(r) => write!(f, concat!(stringify!($name), "({:?})"), String::from_utf8_lossy(r)),
                }
            }
        }
    };
}

/// `metav1.FieldsV1` (apimachinery v0.37.3): the opaque `managedFields`
/// field set, kept verbatim.
///
/// Unlike [`RawExtension`], upstream treats nil and empty `Raw` alike
/// (`len(raw) == 0` marshals to JSON `null` and omits protobuf field 1), so
/// this type stores a plain buffer where empty means "unset".
///
/// v0.37.3 also accepts CBOR-encoded field sets (first byte `0xf6`,
/// `0xa0..=0xbf` or `0xc6..=0xdb`, e.g. a protobuf-carried empty map `a0`)
/// and [`Self::write_json`] transcodes them to JSON exactly like upstream's
/// `cbor.Unmarshal` into `map[string]interface{}` + `json.Marshal`.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct FieldsV1 {
    raw: Vec<u8>,
}

const _: () = assert!(core::mem::size_of::<FieldsV1>() <= 24);

impl FieldsV1 {
    /// Wraps raw bytes (normally one JSON object).
    #[must_use]
    pub fn new(raw: Vec<u8>) -> Self {
        Self { raw }
    }

    /// `GetRawBytes()` (empty = unset).
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Takes the raw bytes out.
    #[must_use]
    pub fn into_raw(self) -> Vec<u8> {
        self.raw
    }

    /// True when `len(GetRawBytes()) == 0`.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.raw.is_empty()
    }

    /// True when the first byte classifies the payload as CBOR
    /// (`getContentType() == fieldsV1InvalidOrValidCBORObject`).
    #[must_use]
    pub fn is_cbor(&self) -> bool {
        matches!(self.raw.first(), Some(&(0xf6 | 0xa0..=0xbf | 0xc6..=0xdb)))
    }

    /// `FieldsV1.MarshalJSON` through `json.Marshal`: `null` when empty,
    /// CBOR payloads ([`Self::is_cbor`]) transcoded into a JSON object (or
    /// `null`), else the raw bytes validated and compacted with HTML escaping.
    pub fn write_json(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        if self.raw.is_empty() {
            out.extend_from_slice(b"null");
            return Ok(());
        }
        if self.is_cbor() {
            return cbor::to_json(&self.raw, cbor::Top::Map, out);
        }
        json::compact(&self.raw, out)
    }

    /// `FieldsV1.UnmarshalJSON(raw)`: `null` leaves the value unchanged,
    /// anything else replaces it verbatim (it must be valid JSON, which the
    /// enclosing upstream decoder guarantees).
    pub fn read_json(&mut self, raw: &[u8]) -> Result<(), Error> {
        if raw == b"null" {
            return Ok(());
        }
        if !json::valid(raw) {
            return Err(invalid("invalid JSON in raw value"));
        }
        self.raw.clear();
        self.raw.extend_from_slice(raw);
        Ok(())
    }

    /// Size of the protobuf body (`bytes Raw = 1` when non-empty).
    #[must_use]
    pub fn proto_len(&self) -> usize {
        if self.raw.is_empty() {
            0
        } else {
            pb::bytes_len(self.raw.len())
        }
    }

    /// `FieldsV1.Marshal`: field 1 when `Raw` is non-empty.
    pub fn write_proto(&self, out: &mut Vec<u8>) {
        if !self.raw.is_empty() {
            pb::put_bytes(out, 0x0a, &self.raw);
        }
    }

    /// `FieldsV1.Unmarshal` (merging; field 1 replaces `Raw`).
    pub fn read_proto(&mut self, body: &[u8]) -> Result<(), Error> {
        let mut raw = None;
        read_raw_field(body, &mut raw)?;
        if let Some(r) = raw {
            self.raw = r;
        }
        Ok(())
    }
}

impl fmt::Debug for FieldsV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FieldsV1({:?})", String::from_utf8_lossy(&self.raw))
    }
}

/// `runtime.cborSelfDescribed`: the tag-55799 head that marks CBOR payloads.
const CBOR_SELF_DESCRIBED: &[u8] = &[0xd9, 0xd9, 0xf7];

raw_bytes_type!(
    /// `runtime.RawExtension`: an embedded object kept as raw bytes (the
    /// in-memory `Object` form is a higher layer's concern). `nil` and empty
    /// differ here: empty `Raw` marshals as an error (unrecognised content
    /// type) and is still written as protobuf field 1. CBOR payloads
    /// (self-described prefix `d9 d9 f7`) are transcoded by `write_json`.
    RawExtension,
    "RawExtension"
);

/// An `interface{}` value (`metav1.TableRow.cells`), held as its canonical
/// compact JSON: exactly what upstream re-emits after decoding into Go
/// `interface{}` with `sigs.k8s.io/json` (sorted keys, last duplicate wins,
/// `int64`-preserved integers, Go float formatting, HTML-safe strings).
///
/// The default value is JSON `null` (Go `nil`). `Table` is JSON-only
/// upstream; the protobuf methods frame the canonical JSON like
/// [`RawExtension`] so values survive RustKube-internal protobuf storage.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Any {
    json: Vec<u8>,
}

const _: () = assert!(core::mem::size_of::<Any>() <= 24);

impl Any {
    /// Canonicalises one JSON value.
    pub fn from_json(raw: &[u8]) -> Result<Self, Error> {
        let mut v = Self::default();
        v.read_json(raw)?;
        Ok(v)
    }

    /// The canonical JSON encoding (`null` for the default value).
    #[must_use]
    pub fn as_json(&self) -> &[u8] {
        if self.json.is_empty() {
            b"null"
        } else {
            &self.json
        }
    }

    /// True for `nil` (JSON `null`).
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.as_json() == b"null"
    }

    /// `json.Marshal(v)`: appends the canonical JSON.
    pub fn write_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_json());
    }

    /// `json.Unmarshal(raw, &v)` into `interface{}`.
    pub fn read_json(&mut self, raw: &[u8]) -> Result<(), Error> {
        let mut out = Vec::with_capacity(raw.len());
        json::canonical_any(raw, &mut out)?;
        if out == b"null" {
            out.clear();
        }
        self.json = out;
        Ok(())
    }

    /// Size of the (RustKube-internal) protobuf body.
    #[must_use]
    pub fn proto_len(&self) -> usize {
        pb::bytes_len(self.as_json().len())
    }

    /// Writes field 1 = canonical JSON.
    pub fn write_proto(&self, out: &mut Vec<u8>) {
        pb::put_bytes(out, 0x0a, self.as_json());
    }

    /// Reads field 1 and re-canonicalises it.
    pub fn read_proto(&mut self, body: &[u8]) -> Result<(), Error> {
        let mut raw = None;
        read_raw_field(body, &mut raw)?;
        match raw {
            Some(r) => self.read_json(&r),
            None => Ok(()),
        }
    }
}

impl fmt::Debug for Any {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Any({})", String::from_utf8_lossy(self.as_json()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_v1_json_and_proto() {
        let mut f = FieldsV1::default();
        let mut out = Vec::new();
        f.write_json(&mut out).unwrap();
        assert_eq!(out, b"null");
        f.read_json(b"{ \"f:metadata\" : { \"f:a<b\": {} } }")
            .unwrap();
        out.clear();
        f.write_json(&mut out).unwrap();
        assert_eq!(out, br#"{"f:metadata":{"f:a\u003cb":{}}}"#);
        f.read_json(b"null").unwrap();
        assert!(!f.raw().is_empty());
        assert!(!f.is_zero());
        assert!(f.read_json(b"{").is_err());
        // Empty == unset: `null` JSON, no protobuf field.
        out.clear();
        FieldsV1::new(Vec::new()).write_json(&mut out).unwrap();
        assert_eq!(out, b"null");
        let mut b = Vec::new();
        FieldsV1::new(Vec::new()).write_proto(&mut b);
        assert!(b.is_empty());
        f.write_proto(&mut b);
        assert_eq!(b.len(), f.proto_len());
        let mut back = FieldsV1::default();
        back.read_proto(&b).unwrap();
        assert_eq!(back, f);
        back.read_proto(&[0x0a, 0x00]).unwrap();
        assert!(back.is_zero());
        assert!(FieldsV1::new(vec![0xa1, 0x60, 0x60]).is_cbor());
        // CBOR {"": ""} transcodes like upstream.
        out.clear();
        FieldsV1::new(vec![0xa1, 0x60, 0x60])
            .write_json(&mut out)
            .unwrap();
        assert_eq!(out, br#"{"":""}"#);
    }

    #[test]
    fn cbor_payloads_transcode_like_upstream() {
        let json = |f: &FieldsV1| {
            let mut o = Vec::new();
            f.write_json(&mut o).map(|()| String::from_utf8(o).unwrap())
        };
        // Protobuf-carried empty maps, bare and self-described.
        let mut f = FieldsV1::default();
        f.read_proto(&[0x0a, 0x01, 0xa0]).unwrap();
        assert_eq!(json(&f).unwrap(), "{}");
        f.read_proto(&[0x0a, 0x04, 0xd9, 0xd9, 0xf7, 0xa0]).unwrap();
        assert_eq!(json(&f).unwrap(), "{}");
        // {"f:metadata": {"f:labels": {}}}
        let mut m = vec![0xa1, 0x6a];
        m.extend_from_slice(b"f:metadata");
        m.extend_from_slice(&[0xa1, 0x68]);
        m.extend_from_slice(b"f:labels");
        m.push(0xa0);
        assert_eq!(
            json(&FieldsV1::new(m.clone())).unwrap(),
            r#"{"f:metadata":{"f:labels":{}}}"#
        );
        // A CBOR array is not a field set.
        assert!(json(&FieldsV1::new(vec![0xd9, 0xd9, 0xf7, 0x80])).is_err());

        let rjson = |r: &RawExtension| {
            let mut o = Vec::new();
            r.write_json(&mut o).map(|()| String::from_utf8(o).unwrap())
        };
        let mut sd = vec![0xd9, 0xd9, 0xf7];
        sd.extend_from_slice(&m);
        assert_eq!(
            rjson(&RawExtension::new(sd)).unwrap(),
            r#"{"f:metadata":{"f:labels":{}}}"#
        );
        assert_eq!(
            rjson(&RawExtension::new(vec![
                0xd9, 0xd9, 0xf7, 0x82, 0x01, 0x61, b'<'
            ]))
            .unwrap(),
            r#"[1,"\u003c"]"#
        );
        // Without the self-described prefix a bare CBOR map is not JSON.
        assert!(rjson(&RawExtension::new(vec![0xa0])).is_err());
    }

    #[test]
    fn raw_extension_nil_vs_empty() {
        let mut out = Vec::new();
        RawExtension::default().write_json(&mut out).unwrap();
        assert_eq!(out, b"null");
        assert!(RawExtension::new(Vec::new()).write_json(&mut out).is_err());
        let mut b = Vec::new();
        RawExtension::new(Vec::new()).write_proto(&mut b);
        assert_eq!(b, [0x0a, 0x00]);
        let mut back = RawExtension::default();
        back.read_proto(&b).unwrap();
        assert_eq!(back.raw(), Some(&b""[..]));
        let mut none = Vec::new();
        RawExtension::default().write_proto(&mut none);
        assert!(none.is_empty());
    }

    #[test]
    fn any_is_canonical() {
        let a = Any::from_json(br#" {"z": 1.50, "a": [true, null, "x"]} "#).unwrap();
        assert_eq!(a.as_json(), br#"{"a":[true,null,"x"],"z":1.5}"#);
        assert!(Any::from_json(b"null").unwrap().is_zero());
        assert!(Any::default().is_zero());
        let mut b = Vec::new();
        a.write_proto(&mut b);
        let mut back = Any::default();
        back.read_proto(&b).unwrap();
        assert_eq!(back, a);
    }
}
