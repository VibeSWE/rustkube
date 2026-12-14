//! Hand-written well-known types referenced by every generated API group
//! (`wellknown_path` in `apigen/manifest.json`), with codecs that match
//! `k8s.io/apimachinery` v0.37.3 byte for byte on both wires:
//!
//! | Type            | Go type                | JSON                         | Protobuf body                   |
//! |-----------------|------------------------|------------------------------|---------------------------------|
//! | [`Time`]        | `metav1.Time`          | RFC 3339 seconds / `null`    | `{seconds, nanos: 0}` / empty   |
//! | [`MicroTime`]   | `metav1.MicroTime`     | RFC 3339, 6 digits / `null`  | `{seconds, nanos (µs)}` / empty |
//! | [`Duration`]    | `metav1.Duration`      | `time.Duration.String()`     | `{duration (ns) = 1}`           |
//! | [`Quantity`]    | `resource.Quantity`    | canonical string             | `{string = 1}`                  |
//! | [`IntOrString`] | `intstr.IntOrString`   | number or string             | `{type, intVal, strVal}`        |
//! | [`FieldsV1`]    | `metav1.FieldsV1`      | compacted JSON (CBOR transcoded) / `null` | `{raw = 1}` when non-empty |
//! | [`RawExtension`]| `runtime.RawExtension` | compacted JSON (CBOR transcoded) / `null` | `{raw = 1}` when non-nil   |
//! | [`Any`]         | `interface{}`          | canonical re-encoding        | (JSON-only upstream)            |
//!
//! Every type implements the generated [`Value`] / [`WellKnown`] contract and
//! [`WireCodec`]. A table-driven codec receives well-known fields through
//! `ValueVisitor::well_known::<W>` and resolves the concrete type with
//! [`WellKnownRef::of`] / [`WellKnownMut::of`], a `match` on the constant
//! [`WellKnown::KIND`] that monomorphisation folds to a single arm.
//!
//! JSON readers take one complete JSON value token (`null` included, no
//! surrounding whitespace), exactly what Go's decoder hands `UnmarshalJSON`.
//! Protobuf readers take the message body (without key and length) and merge
//! into `self` like gogo's `Unmarshal`.

mod cbor;
mod duration;
mod error;
mod intstr;
pub(crate) mod json;
mod micro_time;
mod pb;
mod quantity;
mod raw;
mod time;

use std::any::Any as StdAny;

pub use self::duration::Duration;
pub use self::error::{Error, ErrorKind};
pub use self::intstr::IntOrString;
pub use self::micro_time::MicroTime;
pub use self::quantity::{Format, Quantity, QuantityError};
pub use self::raw::{Any, FieldsV1, Json, RawExtension, scan_raw_field};
pub use self::time::{GO_ZERO_TIME_SECS, Time};

use crate::generated::schema::{Kind, Value, ValueVisitor, ValueVisitorMut, WellKnown};

pub use json::JsonTopKind;

/// `encoding/json.Valid`: true when `raw` is exactly one JSON value (with
/// optional surrounding whitespace) nested at most 10 000 levels deep.
///
/// Like Go's `json.Valid` (and the `sigs.k8s.io/json` decoder the apiserver
/// uses), this is a **syntax** check only: raw bytes that are not valid UTF-8
/// are accepted inside strings (decoding later replaces each with U+FFFD).
/// That is what upstream parity requires; at a network boundary that must
/// enforce RFC 8259 §8.1 (JSON text is UTF-8), use [`is_valid_json_utf8`].
///
/// Every `read_json` expects a token the enclosing decoder has already
/// validated; engines that hand raw bytes in directly call this first.
#[must_use]
pub fn is_valid_json(raw: &[u8]) -> bool {
    json::valid(raw)
}

/// Validates `raw` identically to Go's `var v any; json.Unmarshal(raw, &v)`
/// (`encoding/json/decode.go:838-847`), returning its top-level JSON kind or
/// Go's syntax / `float64`-overflow error text.
///
/// # Errors
///
/// Returns Go's `encoding/json` error string on invalid syntax, excessive
/// nesting (`> 10 000`), or a number outside finite `f64` range (e.g. `1e400`).
pub fn validate_json_any(raw: &[u8]) -> Result<JsonTopKind, String> {
    json::validate_any(raw)
}

/// Strict RFC 8259 validity: [`is_valid_json`] **and** the whole input is
/// well-formed UTF-8 (no lone surrogates, overlongs or stray bytes).
#[must_use]
pub fn is_valid_json_utf8(raw: &[u8]) -> bool {
    core::str::from_utf8(raw).is_ok() && json::valid(raw)
}

/// Appends `s` as a JSON string exactly like Go's HTML-safe `encoding/json`
/// (`\u003c`, `\u003e`, `\u0026`, `\u2028`, `\u2029`, short escapes for
/// `\b \f \n \r \t`, `\u00XX` for other control bytes). Shared with the
/// descriptor-driven codecs (`rk-wire`) so every string on the wire is escaped
/// by the single differential-tested implementation.
pub fn write_json_string(s: &str, out: &mut Vec<u8>) {
    json::write_str(s, out);
}

/// Appends `f` exactly like Go `encoding/json` formats a `float64` (shortest
/// round-trip digits, `e` notation below `1e-6` / from `1e21`, Go's
/// `e+21` / `e-7` exponent spelling and tie-to-even digit choice).
pub fn write_json_float(f: f64, out: &mut Vec<u8>) {
    json::write_go_float(f, out);
}

/// [`write_json_float`]'s bytes for `f`, passed to `k` from a stack buffer
/// (zero heap allocations) — for encoders that write into an `io::Write`
/// rather than a `Vec`.
pub fn with_json_float<R>(f: f64, k: impl FnOnce(&[u8]) -> R) -> R {
    json::with_go_float(f, k)
}

/// Decodes the JSON string token starting at `b[start] == b'"'` into `out`
/// with Go's replacement rules (each invalid UTF-8 byte and each unpaired
/// surrogate becomes U+FFFD; raw control characters are rejected); returns
/// the index just past the closing quote.
pub fn decode_json_string(b: &[u8], start: usize, out: &mut String) -> Result<usize, Error> {
    json::decode_str(b, start, out)
}

/// The wire codec every well-known type implements (see the module docs for
/// the exact upstream method each one mirrors).
pub trait WireCodec {
    /// Appends the JSON encoding (`json.Marshal`). Fails only for raw payloads
    /// that are not valid JSON ([`FieldsV1`], [`RawExtension`]).
    fn write_json(&self, out: &mut Vec<u8>) -> Result<(), Error>;
    /// `UnmarshalJSON(raw)` for one complete JSON value token.
    fn read_json(&mut self, raw: &[u8]) -> Result<(), Error>;
    /// Exact size of [`WireCodec::write_proto`]'s output.
    fn proto_len(&self) -> usize;
    /// Appends the protobuf message body.
    fn write_proto(&self, out: &mut Vec<u8>);
    /// Merges a protobuf message body into `self`.
    fn read_proto(&mut self, body: &[u8]) -> Result<(), Error>;
    /// Go `IsZero()` / zero value (what `omitzero` omits).
    fn is_zero(&self) -> bool;
}

macro_rules! well_known {
    ($($t:ident => $json:ident),* $(,)?) => {$(
        impl Value for $t {
            #[inline]
            fn accept<V: ValueVisitor>(&self, v: &mut V) {
                v.well_known(self);
            }
            #[inline]
            fn accept_mut<V: ValueVisitorMut>(&mut self, v: &mut V) {
                v.well_known(self);
            }
        }

        impl WellKnown for $t {
            const KIND: Kind = Kind::$t;
        }

        impl WireCodec for $t {
            #[inline]
            fn write_json(&self, out: &mut Vec<u8>) -> Result<(), Error> {
                well_known!(@json $json self out)
            }
            #[inline]
            fn read_json(&mut self, raw: &[u8]) -> Result<(), Error> {
                $t::read_json(self, raw)
            }
            #[inline]
            fn proto_len(&self) -> usize {
                $t::proto_len(self)
            }
            #[inline]
            fn write_proto(&self, out: &mut Vec<u8>) {
                $t::write_proto(self, out);
            }
            #[inline]
            fn read_proto(&mut self, body: &[u8]) -> Result<(), Error> {
                $t::read_proto(self, body)
            }
            #[inline]
            fn is_zero(&self) -> bool {
                $t::is_zero(self)
            }
        }
    )*

        /// Shared view of a well-known value with its concrete type.
        #[derive(Clone, Copy, Debug)]
        pub enum WellKnownRef<'a> {
            $(
                #[doc = concat!("[`", stringify!($t), "`].")]
                $t(&'a $t),
            )*
        }

        /// Mutable view of a well-known value with its concrete type.
        #[derive(Debug)]
        pub enum WellKnownMut<'a> {
            $(
                #[doc = concat!("[`", stringify!($t), "`].")]
                $t(&'a mut $t),
            )*
        }

        impl<'a> WellKnownRef<'a> {
            /// Resolves `v` by its [`WellKnown::KIND`] (`None` only for a
            /// foreign `WellKnown` implementation).
            #[inline]
            pub fn of<W: WellKnown>(v: &'a W) -> Option<Self> {
                let a: &'a dyn StdAny = v;
                match W::KIND {
                    $(Kind::$t => a.downcast_ref::<$t>().map(Self::$t),)*
                    _ => None,
                }
            }

            /// The codec of the referenced value.
            #[must_use]
            pub fn codec(self) -> &'a dyn WireCodec {
                match self {
                    $(Self::$t(v) => v,)*
                }
            }
        }

        impl<'a> WellKnownMut<'a> {
            /// Resolves `v` by its [`WellKnown::KIND`] (`None` only for a
            /// foreign `WellKnown` implementation).
            #[inline]
            pub fn of<W: WellKnown>(v: &'a mut W) -> Option<Self> {
                let a: &'a mut dyn StdAny = v;
                match W::KIND {
                    $(Kind::$t => a.downcast_mut::<$t>().map(Self::$t),)*
                    _ => None,
                }
            }

            /// The codec of the referenced value.
            #[must_use]
            pub fn codec(self) -> &'a mut dyn WireCodec {
                match self {
                    $(Self::$t(v) => v,)*
                }
            }
        }
    };
    (@json infallible $s:ident $out:ident) => {{
        $s.write_json($out);
        Ok(())
    }};
    (@json fallible $s:ident $out:ident) => {
        $s.write_json($out)
    };
}

well_known!(
    Time => infallible,
    MicroTime => infallible,
    Duration => infallible,
    Quantity => infallible,
    IntOrString => fallible,
    FieldsV1 => fallible,
    RawExtension => fallible,
    Json => fallible,
    Any => infallible,
);

const _: () = assert!(core::mem::size_of::<WellKnownRef<'static>>() <= 16);

#[cfg(test)]
mod tests {
    use super::*;

    struct Probe(Vec<u8>);

    impl ValueVisitor for Probe {
        fn bool(&mut self, _: bool) {}
        fn i32(&mut self, _: i32) {}
        fn i64(&mut self, _: i64) {}
        fn u32(&mut self, _: u32) {}
        fn u64(&mut self, _: u64) {}
        fn f64(&mut self, _: f64) {}
        fn str(&mut self, _: &str) {}
        fn bytes(&mut self, _: &[u8]) {}
        fn well_known<W: WellKnown>(&mut self, v: &W) {
            let r = WellKnownRef::of(v).expect("known kind");
            r.codec().write_json(&mut self.0).expect("json");
        }
        fn message<M: crate::generated::schema::Message>(&mut self, _: &M) {}
        fn option<T: Value + Default>(&mut self, v: Option<&T>) {
            if let Some(v) = v {
                v.accept(self);
            }
        }
        fn list<T: Value + Default>(&mut self, v: &[T]) {
            for x in v {
                x.accept(self);
                self.0.push(b' ');
            }
        }
        fn map<T: Value + Default>(&mut self, _: &std::collections::BTreeMap<String, T>) {}
    }

    #[test]
    fn visitor_dispatch_reaches_every_codec() {
        let mut p = Probe(Vec::new());
        Quantity::parse("1.5Gi").unwrap().accept(&mut p);
        p.0.push(b' ');
        Time::from_unix_seconds(0).accept(&mut p);
        p.0.push(b' ');
        Some(IntOrString::from("x")).accept(&mut p);
        p.0.push(b' ');
        vec![Duration::from_nanos(1500), Duration::ZERO].accept(&mut p);
        Any::default().accept(&mut p);
        assert_eq!(
            String::from_utf8(p.0).unwrap(),
            r#""1536Mi" "1970-01-01T00:00:00Z" "x" "1.5µs" "0s" null"#
        );
        assert_eq!(<MicroTime as WellKnown>::KIND, Kind::MicroTime);
        let mut t = Time::ZERO;
        let Some(WellKnownMut::Time(m)) = WellKnownMut::of(&mut t) else {
            panic!("time");
        };
        m.read_json(br#""2000-01-01T00:00:00Z""#).unwrap();
        assert_eq!(t.unix_seconds(), 946_684_800);
    }
}
