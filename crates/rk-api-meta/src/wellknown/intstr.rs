//! `intstr.IntOrString` (`k8s.io/apimachinery/pkg/util/intstr`).

use std::borrow::Cow;
use std::fmt;

use super::error::{Error, ErrorKind, err};
use super::json;
use super::pb;

/// `intstr.IntOrString`: a JSON number or string.
///
/// This is upstream's full struct state `{Type int64, IntVal int32, StrVal
/// string}`, not a two-variant enum, so every upstream behaviour carries over:
///
/// * the **inactive** field survives decoding (`7`, then `"http"`, then `null`
///   reads back as `7`; protobuf re-encoding writes all three fields exactly as
///   received);
/// * `StrVal` is a Go `string`, i.e. arbitrary bytes: protobuf-carried
///   non-UTF-8 strings relay byte for byte (JSON encoding then replaces each
///   bad byte with `\ufffd`, like `json.Marshal`);
/// * an unknown `Type` (e.g. `2`) decodes and re-encodes on protobuf and fails
///   only in [`IntOrString::write_json`] ("impossible IntOrString.Type").
///
/// Callers normally use [`IntOrString::from_int`] / [`IntOrString::from_str`]
/// (or `From<i32>` / `From<&str>`) and [`IntOrString::as_int`] /
/// [`IntOrString::as_str`]. Equality and hashing compare all three fields
/// (Go `==` on the struct).
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct IntOrString {
    ty: i64,
    int_val: i32,
    str_val: Box<[u8]>,
}

const _: () = assert!(core::mem::size_of::<IntOrString>() <= 32);

/// `intstr.Int`.
const INT: i64 = 0;
/// `intstr.String`.
const STRING: i64 = 1;

impl From<i32> for IntOrString {
    /// `intstr.FromInt32`.
    fn from(v: i32) -> Self {
        Self::from_int(v)
    }
}

impl From<&str> for IntOrString {
    /// `intstr.FromString`.
    fn from(v: &str) -> Self {
        Self::from_str(v)
    }
}

impl From<String> for IntOrString {
    /// `intstr.FromString`.
    fn from(v: String) -> Self {
        Self {
            ty: STRING,
            int_val: 0,
            str_val: v.into_bytes().into_boxed_slice(),
        }
    }
}

/// Go `strconv.Atoi` (64-bit `int`), ignoring the error like `IntValue()`:
/// syntax errors yield 0, out-of-range values clamp.
fn go_atoi(b: &[u8]) -> i64 {
    let (neg, digits) = match b.split_first() {
        Some((b'-', d)) => (true, d),
        Some((b'+', d)) => (false, d),
        _ => (false, b),
    };
    if digits.is_empty() {
        return 0;
    }
    let mut n: u64 = 0;
    for &c in digits {
        if !c.is_ascii_digit() {
            return 0;
        }
        // `ParseUint` stops at the first overflow with `maxVal`.
        match n
            .checked_mul(10)
            .and_then(|m| m.checked_add(u64::from(c - b'0')))
        {
            Some(v) => n = v,
            None => return if neg { i64::MIN } else { i64::MAX },
        }
    }
    if neg {
        if n > 1 << 63 {
            i64::MIN
        } else {
            (n as i64).wrapping_neg()
        }
    } else {
        i64::try_from(n).unwrap_or(i64::MAX)
    }
}

impl IntOrString {
    /// `intstr.FromInt32(v)`.
    #[must_use]
    pub fn from_int(v: i32) -> Self {
        Self {
            ty: INT,
            int_val: v,
            str_val: Box::default(),
        }
    }

    /// `intstr.FromString(s)`.
    #[allow(clippy::should_implement_trait)] // infallible, unlike `FromStr::from_str`
    #[must_use]
    pub fn from_str(s: &str) -> Self {
        Self {
            ty: STRING,
            int_val: 0,
            str_val: s.as_bytes().into(),
        }
    }

    /// The int when `Type` is `Int`.
    #[must_use]
    pub fn as_int(&self) -> Option<i32> {
        (self.ty == INT).then_some(self.int_val)
    }

    /// The string when `Type` is `String` (borrowed when `StrVal` is UTF-8,
    /// else with each invalid sequence replaced by U+FFFD).
    #[must_use]
    pub fn as_str(&self) -> Option<Cow<'_, str>> {
        (self.ty == STRING).then(|| String::from_utf8_lossy(&self.str_val))
    }

    /// True when `Type` is `String`.
    #[must_use]
    pub fn is_string(&self) -> bool {
        self.ty == STRING
    }

    /// Upstream `Type` (`0` = Int, `1` = String; other values only arrive
    /// through protobuf and cannot be JSON-encoded).
    #[must_use]
    pub fn type_code(&self) -> i64 {
        self.ty
    }

    /// Raw `IntVal`, whatever the `Type`.
    #[must_use]
    pub fn int_val(&self) -> i32 {
        self.int_val
    }

    /// Raw `StrVal` bytes, whatever the `Type`.
    #[must_use]
    pub fn str_val_bytes(&self) -> &[u8] {
        &self.str_val
    }

    /// `IntValue()`: `strconv.Atoi(StrVal)` for `String` (0 on syntax errors,
    /// clamped on overflow), else `IntVal`.
    #[must_use]
    pub fn int_value(&self) -> i64 {
        if self.ty == STRING {
            go_atoi(&self.str_val)
        } else {
            i64::from(self.int_val)
        }
    }

    /// `StrValue()`: `StrVal` for `String` (lossy UTF-8), else
    /// `strconv.Itoa(IntValue())`.
    #[must_use]
    pub fn str_value(&self) -> Cow<'_, str> {
        if self.ty == STRING {
            String::from_utf8_lossy(&self.str_val)
        } else {
            Cow::Owned(self.int_val.to_string())
        }
    }

    /// True for the Go zero value (all three fields zero), what `omitzero` omits.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.ty == 0 && self.int_val == 0 && self.str_val.is_empty()
    }

    /// `IntOrString.MarshalJSON`: a JSON number or an HTML-safe JSON string;
    /// an unknown `Type` is an error ("impossible IntOrString.Type").
    pub fn write_json(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self.ty {
            INT => out.extend_from_slice(self.int_val.to_string().as_bytes()),
            STRING => json::write_bytes_str(&self.str_val, out),
            _ => return Err(bad_int_or_string("impossible IntOrString.Type")),
        }
        Ok(())
    }

    /// `IntOrString.UnmarshalJSON(raw)`: a string token sets `Type = String`
    /// and `StrVal`; anything else sets `Type = Int` and decodes into `IntVal`
    /// (`null` keeps it, other non-integers or out-of-range numbers are errors
    /// that still leave `Type = Int`, exactly like upstream). The inactive
    /// field is never touched.
    pub fn read_json(&mut self, raw: &[u8]) -> Result<(), Error> {
        if raw.first() == Some(&b'"') {
            self.ty = STRING;
            let mut s = String::new();
            let end = json::decode_str(raw, 0, &mut s)?;
            if end != raw.len() {
                return Err(bad_int_or_string("invalid JSON string"));
            }
            self.str_val = s.into_bytes().into_boxed_slice();
            return Ok(());
        }
        self.ty = INT;
        if raw == b"null" {
            return Ok(());
        }
        if json::scan_number(raw, 0) != Some(raw.len()) {
            return Err(bad_int_or_string("cannot unmarshal non-number into int32"));
        }
        self.int_val = std::str::from_utf8(raw)
            .ok()
            .and_then(|s| s.parse::<i32>().ok())
            .ok_or_else(|| {
                bad_int_or_string("cannot unmarshal number into Go value of type int32")
            })?;
        Ok(())
    }

    /// Size of the protobuf body (`type = 1`, `intVal = 2`, `strVal = 3`, all written).
    #[must_use]
    pub fn proto_len(&self) -> usize {
        2 + pb::varint_len(self.ty as u64)
            + pb::varint_len(i64::from(self.int_val) as u64)
            + pb::bytes_len(self.str_val.len())
    }

    /// `IntOrString.Marshal`: `type`, `intVal` (sign-extended varint) and
    /// `strVal` (raw bytes), always all three.
    pub fn write_proto(&self, out: &mut Vec<u8>) {
        out.push(0x08);
        pb::put_varint(out, self.ty as u64);
        out.push(0x10);
        pb::put_varint(out, i64::from(self.int_val) as u64);
        pb::put_bytes(out, 0x1a, &self.str_val);
    }

    /// `IntOrString.Unmarshal` (merging into the current value): any `type`
    /// is accepted, `intVal` keeps the low 32 bits, `strVal` is kept verbatim.
    pub fn read_proto(&mut self, body: &[u8]) -> Result<(), Error> {
        let (mut ty, mut iv) = (self.ty, self.int_val);
        let mut sv: Option<&[u8]> = None;
        pb::fields(body, |tag, wt, at| {
            match tag {
                1 => {
                    pb::expect(wt, pb::WT_VARINT)?;
                    ty = pb::read_varint(body, at)? as i64;
                }
                2 => {
                    pb::expect(wt, pb::WT_VARINT)?;
                    iv = pb::read_varint(body, at)? as i32;
                }
                3 => {
                    pb::expect(wt, pb::WT_LEN)?;
                    sv = Some(pb::read_len(body, at)?);
                }
                _ => pb::skip_field(body, at, wt)?,
            }
            Ok(())
        })?;
        (self.ty, self.int_val) = (ty, iv);
        if let Some(sv) = sv {
            self.str_val = sv.into();
        }
        Ok(())
    }
}

#[cold]
#[inline(never)]
fn bad_int_or_string(what: &'static str) -> Error {
    err(ErrorKind::IntOrString, what)
}

impl fmt::Debug for IntOrString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ty {
            INT if self.str_val.is_empty() => write!(f, "Int({})", self.int_val),
            STRING if self.int_val == 0 => write!(f, "String({:?})", self.str_value()),
            _ => f
                .debug_struct("IntOrString")
                .field("type", &self.ty)
                .field("int_val", &self.int_val)
                .field("str_val", &String::from_utf8_lossy(&self.str_val))
                .finish(),
        }
    }
}

impl fmt::Display for IntOrString {
    /// `IntOrString.String()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.str_value())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn js(v: &IntOrString) -> Vec<u8> {
        let mut out = Vec::new();
        v.write_json(&mut out).unwrap();
        out
    }

    #[test]
    fn accessors() {
        assert_eq!(IntOrString::from(5).int_value(), 5);
        assert_eq!(IntOrString::from("42").int_value(), 42);
        assert_eq!(IntOrString::from("25%").int_value(), 0);
        assert_eq!(IntOrString::from("-9").int_value(), -9);
        assert_eq!(
            IntOrString::from("99999999999999999999").int_value(),
            i64::MAX
        );
        assert_eq!(
            IntOrString::from("-99999999999999999999").int_value(),
            i64::MIN
        );
        assert_eq!(
            IntOrString::from("99999999999999999999x").int_value(),
            i64::MAX
        );
        assert_eq!(IntOrString::from(7).str_value(), "7");
        assert_eq!(IntOrString::from("x").str_value(), "x");
        assert_eq!(IntOrString::from_int(7).as_int(), Some(7));
        assert_eq!(IntOrString::from_int(7).as_str(), None);
        assert_eq!(IntOrString::from_str("x").as_str().as_deref(), Some("x"));
        assert_eq!(IntOrString::from_str("x").as_int(), None);
        assert!(IntOrString::default().is_zero());
        assert!(!IntOrString::from("").is_zero());
    }

    #[test]
    fn json() {
        let mut v = IntOrString::default();
        v.read_json(br#""a<b""#).unwrap();
        assert_eq!(v, IntOrString::from("a<b"));
        assert_eq!(js(&v), br#""a\u003cb""#);
        v.read_json(b"-12").unwrap();
        assert_eq!(v.as_int(), Some(-12));
        v.read_json(b"null").unwrap();
        assert_eq!(v.as_int(), Some(-12));
        for bad in [&b"1.0"[..], b"1e2", b"true", b"2147483648", b"{}", b"[1]"] {
            assert!(v.read_json(bad).is_err(), "{bad:?}");
        }
    }

    /// Upstream `UnmarshalJSON` only switches `Type` and writes the active
    /// field, so a reused receiver keeps the inactive one.
    #[test]
    fn reused_receiver_keeps_inactive_field() {
        let mut v = IntOrString::default();
        v.read_json(b"7").unwrap();
        v.read_json(br#""http""#).unwrap();
        assert_eq!(v.as_str().as_deref(), Some("http"));
        assert_eq!(v.int_val(), 7);
        v.read_json(b"null").unwrap();
        assert_eq!(v.as_int(), Some(7));
        assert_eq!(js(&v), b"7");
        assert_eq!(v.str_val_bytes(), b"http");
        // A failed int decode still leaves `Type = Int` (and `IntVal` untouched).
        v.read_json(br#""s""#).unwrap();
        assert!(v.read_json(b"1.5").is_err());
        assert_eq!(v.as_int(), Some(7));
    }

    #[test]
    fn proto() {
        for v in [
            IntOrString::from(-1),
            IntOrString::from(80),
            IntOrString::from("http"),
        ] {
            let mut b = Vec::new();
            v.write_proto(&mut b);
            assert_eq!(b.len(), v.proto_len());
            let mut back = IntOrString::default();
            back.read_proto(&b).unwrap();
            assert_eq!(back, v);
        }
        let mut b = Vec::new();
        IntOrString::from(0).write_proto(&mut b);
        assert_eq!(b, [0x08, 0x00, 0x10, 0x00, 0x1a, 0x00]);
    }

    /// Inactive fields, non-UTF-8 `StrVal` and unknown `Type` all relay byte
    /// for byte through protobuf; only JSON encoding rejects `Type = 2`.
    #[test]
    fn proto_relay_fidelity() {
        let body = [0x08, 0x01, 0x10, 0x07, 0x1a, 0x03, b'a', 0xff, b'b'];
        let mut v = IntOrString::default();
        v.read_proto(&body).unwrap();
        assert_eq!((v.type_code(), v.int_val()), (1, 7));
        assert_eq!(v.str_val_bytes(), b"a\xffb");
        let mut again = Vec::new();
        v.write_proto(&mut again);
        assert_eq!(again, body);
        assert_eq!(js(&v), br#""a\ufffdb""#);

        let odd = [0x08, 0x02, 0x10, 0x05, 0x1a, 0x01, b'x'];
        let mut w = IntOrString::default();
        w.read_proto(&odd).unwrap();
        assert_eq!(w.type_code(), 2);
        let mut again = Vec::new();
        w.write_proto(&mut again);
        assert_eq!(again, odd);
        assert!(w.write_json(&mut Vec::new()).is_err());
        assert_eq!((w.int_value(), w.str_value().as_ref()), (5, "5"));
    }
}
