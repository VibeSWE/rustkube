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

#[cold]
#[inline(never)]
fn oom(kind: ErrorKind, e: &std::collections::TryReserveError) -> Error {
    err(kind, format!("out of memory allocating raw payload: {e}"))
}

/// Reserves exact capacity for `target_len` bytes on `dst` **before** any
/// mutation so allocation failure leaves `dst` completely intact.
fn reserve_for_copy(dst: &mut Vec<u8>, target_len: usize, kind: ErrorKind) -> Result<(), Error> {
    if target_len > dst.capacity() {
        dst.try_reserve_exact(target_len.saturating_sub(dst.len()))
            .map_err(|e| oom(kind, &e))?;
    }
    Ok(())
}

/// Copies `src` into `dst`, reserving exact capacity via `try_reserve_exact`
/// **before** clearing `dst` so any allocation failure preserves the existing
/// payload, and empty payloads perform zero heap allocations.
fn copy_bytes(dst: &mut Vec<u8>, src: &[u8], kind: ErrorKind) -> Result<(), Error> {
    if src.is_empty() {
        dst.clear();
        return Ok(());
    }
    reserve_for_copy(dst, src.len(), kind)?;
    dst.clear();
    dst.extend_from_slice(src);
    Ok(())
}

/// Replaces `dst` with `Some(copy of src)` using `try_reserve_exact`, leaving
/// `dst` untouched on allocation failure and performing zero heap allocations
/// when `src` is empty (preserving non-nil empty presence on protobuf).
fn set_opt_bytes(dst: &mut Option<Vec<u8>>, src: &[u8], kind: ErrorKind) -> Result<(), Error> {
    if src.is_empty() {
        match dst {
            Some(v) => v.clear(),
            None => *dst = Some(Vec::new()),
        }
        return Ok(());
    }
    match dst {
        Some(v) => copy_bytes(v, src, kind),
        None => {
            let mut v = Vec::new();
            v.try_reserve_exact(src.len()).map_err(|e| oom(kind, &e))?;
            v.extend_from_slice(src);
            *dst = Some(v);
            Ok(())
        }
    }
}

/// Scans a raw-bytes well-known protobuf body (`bytes raw = 1`) using the
/// single `pb.rs` gogo wire-skipper (handling unknown fields including groups)
/// and returns the winning borrowed field-1 payload without allocating.
///
/// Returning a borrowed slice lets callers (such as `rk-wire`'s protobuf
/// decoder) charge `raw.len()` to a memory budget *before* copying into a
/// `Vec<u8>`, and propagate any wire parse error without falling through.
pub fn scan_raw_field(body: &[u8]) -> Result<Option<&[u8]>, Error> {
    let mut last: Option<&[u8]> = None;
    pb::fields(body, |tag, wt, i| match tag {
        1 => {
            pb::expect(wt, pb::WT_LEN)?;
            last = Some(pb::read_len(body, i)?);
            Ok(())
        }
        _ => pb::skip_field(body, i, wt),
    })?;
    Ok(last)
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
                set_opt_bytes(&mut self.raw, raw, ErrorKind::Json)
            }

            /// Replaces `raw` with a copy of an already-scanned protobuf
            /// field-1 payload (`try_reserve_exact`; zero allocs when empty).
            pub fn set_raw_bytes(&mut self, raw: &[u8]) -> Result<(), Error> {
                set_opt_bytes(&mut self.raw, raw, ErrorKind::Proto)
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
                if let Some(raw) = scan_raw_field(body)? {
                    self.set_raw_bytes(raw)?;
                }
                Ok(())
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
        copy_bytes(&mut self.raw, raw, ErrorKind::Json)
    }

    /// Replaces `raw` with a copy of an already-scanned protobuf field-1
    /// payload (`try_reserve_exact`; zero allocs when empty).
    pub fn set_raw_bytes(&mut self, raw: &[u8]) -> Result<(), Error> {
        copy_bytes(&mut self.raw, raw, ErrorKind::Proto)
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
        if let Some(raw) = scan_raw_field(body)? {
            self.set_raw_bytes(raw)?;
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

/// `apiextensions/v1.JSON`: an arbitrary raw JSON value (`default`, `enum`,
/// `example` inside OpenAPI v3 `JSONSchemaProps`).
///
/// Mirrors upstream `apiextensions/v1.JSON` on both wires:
/// * JSON (`MarshalJSON` / `UnmarshalJSON`): both `nil` (`None`) and empty
///   `[]byte{}` (`Some([])`) marshal to `null`; `null` on decode leaves the
///   current value unchanged.
/// * Protobuf (`generated.pb.go`): preserves `nil` vs non-nil empty presence
///   (`if m.Raw != nil`), so `None` omits field 1 while `Some([])` writes
///   `0a 00` and round-trips back to `0a 00`.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Json {
    raw: Option<Vec<u8>>,
}

const _: () = assert!(core::mem::size_of::<Json>() <= 24);

impl Json {
    /// Wraps raw JSON bytes (`Some(raw)`, non-nil on protobuf).
    #[must_use]
    pub fn new(raw: Vec<u8>) -> Self {
        Self { raw: Some(raw) }
    }

    /// Raw JSON bytes (`None` = Go `nil`).
    #[must_use]
    pub fn raw(&self) -> Option<&[u8]> {
        self.raw.as_deref()
    }

    /// Takes the raw bytes out.
    #[must_use]
    pub fn into_raw(self) -> Option<Vec<u8>> {
        self.raw
    }

    /// True when `raw` is `None` (Go `nil`).
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.raw.is_none()
    }

    /// `JSON.MarshalJSON`: `null` when `None` or empty, else compacted valid JSON.
    pub fn write_json(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self.raw.as_deref() {
            None | Some([]) => {
                out.extend_from_slice(b"null");
                Ok(())
            }
            Some(r) => json::compact(r, out),
        }
    }

    /// `JSON.UnmarshalJSON`: `null` leaves the value unchanged; anything else
    /// replaces `raw` verbatim (must be valid JSON).
    pub fn read_json(&mut self, raw: &[u8]) -> Result<(), Error> {
        if raw == b"null" {
            return Ok(());
        }
        if !json::valid(raw) {
            return Err(invalid("invalid JSON in raw value"));
        }
        set_opt_bytes(&mut self.raw, raw, ErrorKind::Json)
    }

    /// Replaces `raw` with a copy of an already-scanned protobuf field-1
    /// payload (`try_reserve_exact`; zero allocs when empty).
    pub fn set_raw_bytes(&mut self, raw: &[u8]) -> Result<(), Error> {
        set_opt_bytes(&mut self.raw, raw, ErrorKind::Proto)
    }

    /// Size of the protobuf body (`bytes raw = 1` when non-nil).
    #[must_use]
    pub fn proto_len(&self) -> usize {
        self.raw.as_ref().map_or(0, |r| pb::bytes_len(r.len()))
    }

    /// `JSON.Marshal`: field 1 when `raw` is non-nil (`Some([])` emits `0a 00`).
    pub fn write_proto(&self, out: &mut Vec<u8>) {
        if let Some(r) = &self.raw {
            pb::put_bytes(out, 0x0a, r);
        }
    }

    /// `JSON.Unmarshal` (merging; field 1 replaces `raw`).
    pub fn read_proto(&mut self, body: &[u8]) -> Result<(), Error> {
        if let Some(raw) = scan_raw_field(body)? {
            self.set_raw_bytes(raw)?;
        }
        Ok(())
    }
}

impl fmt::Debug for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.raw {
            None => write!(f, "Json(nil)"),
            Some(r) => write!(f, "Json({:?})", String::from_utf8_lossy(r)),
        }
    }
}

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

// Typed Table cells already have a known JSON kind. Encode the scalar
// directly, using the same HTML-safe writer as the canonical JSON path.
impl From<&str> for Any {
    fn from(value: &str) -> Self {
        Self {
            json: json::string_cell(value),
        }
    }
}

impl From<i64> for Any {
    fn from(value: i64) -> Self {
        Self {
            json: value.to_string().into_bytes(),
        }
    }
}

impl From<bool> for Any {
    fn from(value: bool) -> Self {
        Self {
            json: if value {
                b"true".to_vec()
            } else {
                b"false".to_vec()
            },
        }
    }
}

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

    /// Allocated capacity of the retained canonical JSON buffer (`0` for
    /// `null` / default values).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.json.capacity()
    }

    /// Exact canonical byte length that [`Self::read_json`] retains (`0` when
    /// the trimmed input is `"null"`, since `null` stores an empty buffer with
    /// zero heap allocations). Accounts for last-wins duplicate object key
    /// deduplication, and runs in zero heap allocations through 64 active
    /// distinct object keys in any key order at any container nesting depth
    /// (and arbitrarily many keys when already strictly ascending).
    pub fn canonical_len(raw: &[u8]) -> Result<usize, Error> {
        let trimmed = json::trim_ws(raw);
        if trimmed == b"null" {
            return Ok(0);
        }
        json::canonical_any_len(trimmed)
    }

    /// `json.Marshal(v)`: appends the canonical JSON.
    pub fn write_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_json());
    }

    /// `json.Unmarshal(raw, &v)` into `interface{}`, enforcing that the
    /// emitted canonical JSON and live deduplicated working set never exceed
    /// `max_bytes` (without allocating buffers sized to raw input whitespace).
    ///
    /// Returns the exact emitted canonical byte length (`0` for `"null"`,
    /// which performs zero heap allocations and sets `capacity() == 0`). On
    /// any syntax or [`ErrorKind::BudgetExceeded`] error, `self` is left
    /// untouched.
    pub fn read_json_bounded(&mut self, raw: &[u8], max_bytes: usize) -> Result<usize, Error> {
        let trimmed = json::trim_ws(raw);
        if trimmed == b"null" {
            self.json = Vec::new();
            return Ok(0);
        }
        let mut out = Vec::new();
        json::canonical_any_bounded(trimmed, max_bytes, &mut out)?;
        let len = out.len();
        self.json = out;
        Ok(len)
    }

    /// `json.Unmarshal(raw, &v)` into `interface{}`.
    pub fn read_json(&mut self, raw: &[u8]) -> Result<(), Error> {
        self.read_json_bounded(raw, usize::MAX).map(|_| ())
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

    /// Reads field 1 and re-canonicalises it without an intermediate copy.
    pub fn read_proto(&mut self, body: &[u8]) -> Result<(), Error> {
        if let Some(raw) = scan_raw_field(body)? {
            self.read_json(raw)?;
        }
        Ok(())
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
    fn typed_cells_match_canonical_json() {
        for value in [
            "",
            "null",
            "123",
            "雪🦀",
            "\0\r\n\t\"\\",
            "<>&\u{2028}\u{2029}",
        ] {
            let mut encoded = Vec::new();
            json::write_str(value, &mut encoded);
            let cell = Any::from(value);
            assert_eq!(cell, Any::from_json(&encoded).unwrap());
            assert_eq!(cell.capacity(), encoded.len());
        }
        for value in [i64::MIN, -1, 0, 1, 9_007_199_254_740_993, i64::MAX] {
            assert_eq!(
                Any::from(value),
                Any::from_json(value.to_string().as_bytes()).unwrap()
            );
        }
        for value in [false, true] {
            assert_eq!(
                Any::from(value),
                Any::from_json(value.to_string().as_bytes()).unwrap()
            );
        }
    }

    #[test]
    fn any_is_canonical() {
        let a = Any::from_json(br#" {"z": 1.50, "a": [true, null, "x"]} "#).unwrap();
        assert_eq!(a.as_json(), br#"{"a":[true,null,"x"],"z":1.5}"#);
        let null_any = Any::from_json(b"null").unwrap();
        assert!(null_any.is_zero());
        assert_eq!(null_any.capacity(), 0);
        let mut reset_any = a.clone();
        reset_any.read_json(b" \t null \r\n ").unwrap();
        assert!(reset_any.is_zero());
        assert_eq!(reset_any.capacity(), 0);
        assert_eq!(Any::canonical_len(b"null").unwrap(), 0);
        assert_eq!(Any::canonical_len(br#""<""#).unwrap(), 8);
        assert!(Any::default().is_zero());
        assert_eq!(Any::default().capacity(), 0);
        let mut b = Vec::new();
        a.write_proto(&mut b);
        let mut back = Any::default();
        back.read_proto(&b).unwrap();
        assert_eq!(back, a);

        // Duplicate keys: exact canonical length = 7 (`{"a":2}`), succeeds at
        // budget 7, fails with BudgetExceeded at 6 while preserving prior value.
        assert_eq!(Any::canonical_len(br#"{"a":1,"a":2}"#).unwrap(), 7);
        let mut dup = Any::from_json(b"true").unwrap();
        let err = dup.read_json_bounded(br#"{"a":1,"a":2}"#, 6).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BudgetExceeded);
        assert_eq!(dup.as_json(), b"true");
        assert_eq!(dup.read_json_bounded(br#"{"a":1,"a":2}"#, 7).unwrap(), 7);
        assert_eq!(dup.as_json(), br#"{"a":2}"#);

        // Whitespace-padded container stays bounded to canonical size.
        let ws = format!("[{}0]", " ".repeat(10_000));
        let mut ws_any = Any::from_json(b"42").unwrap();
        let ws_err = ws_any.read_json_bounded(ws.as_bytes(), 2).unwrap_err();
        assert_eq!(ws_err.kind(), ErrorKind::BudgetExceeded);
        assert_eq!(ws_any.as_json(), b"42");
        assert_eq!(ws_any.read_json_bounded(ws.as_bytes(), 3).unwrap(), 3);
        assert_eq!(ws_any.as_json(), b"[0]");
        assert!(ws_any.capacity() <= 3);
    }

    #[test]
    fn set_raw_bytes_reserves_before_clearing_on_oom() {
        let mut j = Json::new(br#"{"keep":1}"#.to_vec());
        let mut r = RawExtension::new(br#"{"keep":2}"#.to_vec());
        let mut f = FieldsV1::new(br#"{"keep":3}"#.to_vec());

        // Trigger a deterministic `TryReserveError::CapacityOverflow` before
        // any clear/overwrite and verify existing payloads remain intact.
        let j_buf = j.raw.as_mut().unwrap();
        let je = reserve_for_copy(j_buf, usize::MAX, ErrorKind::Proto).unwrap_err();
        assert_eq!(je.kind(), ErrorKind::Proto);
        assert_eq!(j.raw(), Some(&br#"{"keep":1}"#[..]));

        let r_buf = r.raw.as_mut().unwrap();
        let re = reserve_for_copy(r_buf, usize::MAX, ErrorKind::Proto).unwrap_err();
        assert_eq!(re.kind(), ErrorKind::Proto);
        assert_eq!(r.raw(), Some(&br#"{"keep":2}"#[..]));

        let fe = reserve_for_copy(&mut f.raw, usize::MAX, ErrorKind::Proto).unwrap_err();
        assert_eq!(fe.kind(), ErrorKind::Proto);
        assert_eq!(f.raw(), br#"{"keep":3}"#);

        // Normal set_raw_bytes growth, in-place shrink, and empty transitions.
        j.set_raw_bytes(br#"{"replacement":"longer-payload"}"#)
            .unwrap();
        assert_eq!(j.raw(), Some(&br#"{"replacement":"longer-payload"}"#[..]));
        j.set_raw_bytes(b"1").unwrap();
        assert_eq!(j.raw(), Some(&b"1"[..]));
        j.set_raw_bytes(b"").unwrap();
        assert_eq!(j.raw(), Some(&b""[..]));

        r.set_raw_bytes(br#"{"ok":true}"#).unwrap();
        assert_eq!(r.raw(), Some(&br#"{"ok":true}"#[..]));
        f.set_raw_bytes(br#"{"f:a":{}}"#).unwrap();
        assert_eq!(f.raw(), br#"{"f:a":{}}"#);
    }

    #[test]
    fn scan_raw_field_skips_unknown_groups() {
        // Unknown group field 5 (0x2b 0x08 0x01 0x2c) followed by field 1 = "hello".
        let wire = [
            0x2b, 0x08, 0x01, 0x2c, 0x0a, 0x05, b'h', b'e', b'l', b'l', b'o',
        ];
        assert_eq!(scan_raw_field(&wire).unwrap(), Some(&b"hello"[..]));
        // Duplicate field 1: last wins.
        let dup = [0x0a, 0x03, b'a', b'b', b'c', 0x2b, 0x2c, 0x0a, 0x01, b'z'];
        assert_eq!(scan_raw_field(&dup).unwrap(), Some(&b"z"[..]));
        // Unclosed group errors.
        assert!(scan_raw_field(&[0x2b, 0x08, 0x01]).is_err());
    }

    #[test]
    fn json_value_json_and_proto() {
        let mut j = Json::default();
        assert!(j.is_zero());
        let mut out = Vec::new();
        j.write_json(&mut out).unwrap();
        assert_eq!(out, b"null");
        assert_eq!(j.proto_len(), 0);

        j.read_json(br#" { "a" : [ 1, "x<y", true ] } "#).unwrap();
        assert!(!j.is_zero());
        out.clear();
        j.write_json(&mut out).unwrap();
        assert_eq!(out, br#"{"a":[1,"x\u003cy",true]}"#);

        // `null` leaves current value unchanged (upstream UnmarshalJSON).
        j.read_json(b"null").unwrap();
        assert!(!j.is_zero());
        assert!(j.read_json(b"{").is_err());

        let mut pb = Vec::new();
        j.write_proto(&mut pb);
        assert_eq!(pb.len(), j.proto_len());
        let mut back = Json::default();
        back.read_proto(&pb).unwrap();
        assert_eq!(back, j);

        // Protobuf nil vs present-empty (`0a 00`) parity with upstream generated.pb.go.
        let mut nil_pb = Vec::new();
        Json::default().write_proto(&mut nil_pb);
        assert!(nil_pb.is_empty());

        let empty = Json::new(Vec::new());
        assert_eq!(empty.raw(), Some(&b""[..]));
        assert!(!empty.is_zero());
        out.clear();
        empty.write_json(&mut out).unwrap();
        assert_eq!(out, b"null");
        assert_eq!(empty.proto_len(), 2);
        let mut empty_pb = Vec::new();
        empty.write_proto(&mut empty_pb);
        assert_eq!(empty_pb, [0x0a, 0x00]);
        let mut empty_back = Json::default();
        empty_back.read_proto(&[0x0a, 0x00]).unwrap();
        assert_eq!(empty_back, empty);
        let mut reencoded = Vec::new();
        empty_back.write_proto(&mut reencoded);
        assert_eq!(reencoded, [0x0a, 0x00]);
    }
}
