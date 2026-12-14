//! JSON bytes of custom-resource objects as upstream writes them (F-347).
//!
//! Upstream decodes a custom resource into `map[string]interface{}` (an
//! integer token that fits `int64` stays `int64`, every other number becomes
//! `float64`) and writes it back with Go's `encoding/json`, which prints a
//! `float64` with the shortest round-trip digits, **without** a trailing
//! `.0`, in `'e'` form only outside `[1e-6, 1e21)` and with Go's exponent
//! spelling (`1e+21`, `1e-7`). `serde_json` writes `1.0`, `1000.0` and
//! `9.223372036854776e+18` for the same values, so a typed Go client that
//! decodes an integer field into `int64` fails on rustkube's `1.0` where it
//! reads upstream's `1`.
//!
//! Every place that writes a custom resource's JSON **outward** — API
//! responses (get, list, create, update, patch, Table, partial metadata),
//! watch events, storage bytes, conversion and admission webhook requests,
//! and the current object a patch is applied to (upstream encodes it with
//! Go too) — uses [`to_vec`] / [`to_vec_pretty`] / [`to_writer`]. Purely
//! internal `Value` → `DynDoc` hops keep `serde_json`'s `1.0`, so a float
//! stays a float inside one request exactly as it does in upstream's memory.
//!
//! Integers are untouched: `serde_json` keeps an integer token beyond
//! `int64` (e.g. `9223372036854775808`) as `u64` and writes it exactly,
//! where upstream has rounded it to `float64` (`9223372036854776000`); that
//! decode-side gap is F-348's, not this encoder's.
//!
//! Stored rc16 bytes such as `1.0` decode to the same `f64` as `1`, so
//! existing objects read back identically; they are re-encoded in this
//! spelling on their next write.

use std::io;

use serde::Serialize;
use serde_json::ser::{CompactFormatter, Formatter, PrettyFormatter, Serializer};

/// A `serde_json` [`Formatter`] that writes `f64` exactly like Go's
/// `encoding/json` ([`rk_api_meta::write_json_float`], differential-tested
/// against Go) and delegates everything else to `F`.
#[derive(Debug, Clone, Default)]
pub struct GoFloats<F>(pub F);

impl<F: Formatter> Formatter for GoFloats<F> {
    #[inline]
    fn write_f64<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f64) -> io::Result<()> {
        // `serde_json` maps non-finite floats to `null` before calling this;
        // stay total anyway.
        if value.is_finite() {
            rk_api_meta::with_json_float(value, |b| writer.write_all(b))
        } else {
            writer.write_all(b"null")
        }
    }

    #[inline]
    fn write_f32<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f32) -> io::Result<()> {
        self.write_f64(writer, f64::from(value))
    }

    #[inline]
    fn begin_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.begin_array(writer)
    }

    #[inline]
    fn end_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_array(writer)
    }

    #[inline]
    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.0.begin_array_value(writer, first)
    }

    #[inline]
    fn end_array_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_array_value(writer)
    }

    #[inline]
    fn begin_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.begin_object(writer)
    }

    #[inline]
    fn end_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_object(writer)
    }

    #[inline]
    fn begin_object_key<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.0.begin_object_key(writer, first)
    }

    #[inline]
    fn end_object_key<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_object_key(writer)
    }

    #[inline]
    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.begin_object_value(writer)
    }

    #[inline]
    fn end_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.0.end_object_value(writer)
    }
}

/// Writes `v` compactly with Go's float spelling.
///
/// # Errors
/// Whatever `serde_json` or `w` reports.
pub fn to_writer<W: io::Write, T: ?Sized + Serialize>(w: W, v: &T) -> serde_json::Result<()> {
    v.serialize(&mut Serializer::with_formatter(
        w,
        GoFloats(CompactFormatter),
    ))
}

/// `v` as compact JSON with Go's float spelling (`serde_json::to_vec` otherwise).
///
/// # Errors
/// Whatever `serde_json` reports (a map key that is not a string).
pub fn to_vec<T: ?Sized + Serialize>(v: &T) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    to_writer(&mut out, v)?;
    Ok(out)
}

/// `v` as two-space indented JSON with Go's float spelling
/// (`serde_json::to_vec_pretty` otherwise).
///
/// # Errors
/// Whatever `serde_json` reports.
pub fn to_vec_pretty<T: ?Sized + Serialize>(v: &T) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    v.serialize(&mut Serializer::with_formatter(
        &mut out,
        GoFloats(PrettyFormatter::new()),
    ))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    fn enc(v: &Value) -> String {
        String::from_utf8(super::to_vec(v).expect("encode")).expect("utf8")
    }

    fn num(raw: &str) -> String {
        enc(&serde_json::from_str::<Value>(raw).expect("parse"))
    }

    /// F-347: the spelling Go's `encoding/json` gives each decoded value
    /// (kind v1.37 byte oracle: `1.0`→`1`, `1e3`→`1000`, `2^63`→
    /// `9223372036854776000`; `strconv.FormatFloat(f, 'f'|'e', -1, 64)` for
    /// the boundaries).
    #[test]
    fn f347_floats_are_written_like_go() {
        for (raw, want) in [
            ("1.0", "1"),
            ("1e3", "1000"),
            ("1000.0", "1000"),
            ("2.5", "2.5"),
            ("-0.0", "-0"),
            ("0.0", "0"),
            ("9223372036854775808.0", "9223372036854776000"),
            ("9.223372036854776e18", "9223372036854776000"),
            ("1e20", "100000000000000000000"),
            ("1e21", "1e+21"),
            ("1.5e300", "1.5e+300"),
            ("0.000001", "0.000001"),
            ("1e-7", "1e-7"),
            ("1.25e-10", "1.25e-10"),
            ("-1e21", "-1e+21"),
            ("1000000000000000.25", "1000000000000000.2"),
        ] {
            assert_eq!(num(raw), want, "{raw}");
        }
    }

    /// Integers keep `serde_json`'s exact spelling, including beyond `int64`
    /// (F-348 owns upstream's rounding of those) and `2^53 + 1`.
    #[test]
    fn f347_integers_are_unchanged() {
        for raw in [
            "1",
            "-7",
            "9007199254740993",
            "9223372036854775807",
            "-9223372036854775808",
            "9223372036854775808",
            "18446744073709551615",
        ] {
            assert_eq!(num(raw), raw);
        }
    }

    #[test]
    fn f347_objects_and_pretty_output_match_serde_json_but_for_floats() {
        // Keys already sorted, so the map feature `serde_json` was built
        // with (sorted or insertion order) cannot change the bytes.
        let v: Value = serde_json::from_str(
            r#"{"spec":{"b":true,"i":1.0,"n":[2.5,1e21,3],"s":"x<y","z":null}}"#,
        )
        .expect("parse");
        assert_eq!(
            enc(&v),
            r#"{"spec":{"b":true,"i":1,"n":[2.5,1e+21,3],"s":"x<y","z":null}}"#
        );
        let pretty = String::from_utf8(super::to_vec_pretty(&v).expect("pretty")).expect("utf8");
        let theirs = serde_json::to_string_pretty(&v).expect("serde");
        assert_eq!(pretty, theirs.replace("1.0", "1").replace("1e21", "1e+21"));
        // A stored rc16 `1.0` reads back as the value `1` encodes.
        let old: Value = serde_json::from_slice(br#"{"i":1.0}"#).expect("old");
        let new: Value = serde_json::from_slice(&super::to_vec(&old).expect("new")).expect("p");
        let i = |v: &Value| v.get("i").and_then(Value::as_f64);
        assert_eq!(i(&old), Some(1.0));
        assert_eq!(i(&old), i(&new));
        assert_eq!(super::to_vec(&new).expect("again"), br#"{"i":1}"#);
    }

    /// F-347 with F-320 r6's `float_roundtrip`: every finite non-zero `f64`
    /// written in Go's spelling parses back with `serde_json` to the same
    /// bits (shortest digits, `'e'` boundaries, integral values beyond
    /// `u64`, subnormals), so a custom resource survives write, read and
    /// rewrite bit for bit.
    #[test]
    fn f347_go_spelling_round_trips_bit_exactly_through_serde_json() {
        let mut bits: Vec<u64> = Vec::new();
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..200_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            bits.push(x);
        }
        for centre in [
            2_f64.powi(63),
            2_f64.powi(53),
            1e21,
            1e-6,
            1e15 + 0.25,
            f64::MAX,
            f64::MIN_POSITIVE,
        ] {
            let c = centre.to_bits();
            bits.extend(
                (c.saturating_sub(64)..=c.saturating_add(64)).flat_map(|b| [b, b | 1 << 63]),
            );
        }
        bits.extend(1..=64);
        let mut checked = 0_usize;
        for b in bits {
            let f = f64::from_bits(b);
            if !f.is_finite() || b << 1 == 0 {
                continue;
            }
            let text = String::from_utf8(super::to_vec(&f).expect("encode")).expect("utf8");
            let back: Value = serde_json::from_str(&text).expect("parse");
            assert_eq!(
                back.as_f64().map(f64::to_bits),
                Some(b),
                "{text} for {f:e} ({b:#018x})"
            );
            checked += 1;
        }
        assert!(checked > 190_000, "{checked}");
    }
}
