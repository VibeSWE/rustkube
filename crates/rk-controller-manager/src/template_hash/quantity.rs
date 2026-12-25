//! go-spew rendering of a `resource.Quantity` exactly as upstream's
//! kube-controller-manager holds it in memory.
//!
//! KCM decodes objects from protobuf, where a quantity travels as its
//! `String()` text and is rebuilt by `ParseQuantity`
//! (`staging/src/k8s.io/apimachinery/pkg/api/resource/quantity_proto.go`
//! `Unmarshal`). The hashed struct therefore is
//! `ParseQuantity(q.String())` — i.e. `ParseQuantity` applied to
//! [`rk_api_meta::Quantity::as_str`], which is that same `String()` text.
//! `DisableMethods` makes spew print the private fields
//! (`i int64Amount`, `d infDecAmount{*inf.Dec}`, `s cachedString`, `Format`)
//! instead of calling `String()`, so this module re-derives them with a
//! port of the v1.38 `ParseQuantity` (`quantity.go`) that keeps the internal
//! representation: the `int64Amount` fast path and the `inf.Dec` slow path
//! (`big.Int` words + scale). The cached string is always set to the
//! `String()` text (up to v1.37 only for some inputs).

use core::cmp::Ordering;

use super::{SpewSink, write_i64, write_u64};

/// `resource.Format`; the discriminants are upstream's `formatCode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Format {
    /// The zero value (`Format("")`, `formatCodeUnknown`).
    Unknown = 0,
    DecimalExponent = 1,
    BinarySI = 2,
    DecimalSI = 3,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Self::Unknown => "",
            Self::DecimalExponent => "DecimalExponent",
            Self::BinarySI => "BinarySI",
            Self::DecimalSI => "DecimalSI",
        }
    }
}

/// `resource.Nano` (`-9`): the finest scale `ParseQuantity` keeps.
const NANO: i32 = -9;
/// `maxInt64Factors`.
const MAX_INT64_FACTORS: usize = 19;
/// `maxSignificantDigits`: what a decimal quantity keeps.
const MAX_SIGNIFICANT_DIGITS: usize = 29;
/// `maxBinarySISignificantDigits`.
const MAX_BINARY_SIGNIFICANT_DIGITS: usize = 70;

/// The in-memory Go `Quantity` value.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct GoQuantity<'a> {
    /// `i.value`.
    value: i64,
    /// `i.scale`.
    scale: i32,
    /// `d.Dec` (`None` = nil pointer).
    dec: Option<GoDec>,
    /// `s.str` (the `String()` text).
    cached: &'a str,
    /// `Format`, also `s.format`.
    format: Format,
}

/// `inf.Dec{unscaled big.Int{neg, abs}, scale}`.
#[derive(Debug, PartialEq, Eq)]
struct GoDec {
    neg: bool,
    /// `big.nat` words (little-endian `uint64`, normalised).
    abs: Vec<u64>,
    scale: i32,
}

/// The zero `Quantity{}` (`Format` empty), used when the text is unusable.
const ZERO: GoQuantity<'static> = GoQuantity {
    value: 0,
    scale: 0,
    dec: None,
    cached: "",
    format: Format::Unknown,
};

/// Appends spew's `%#v` body (no leading type) of `ParseQuantity(text)`.
pub(super) fn write<W: SpewSink + ?Sized>(out: &mut W, text: &str) {
    let q = parse(text).unwrap_or(ZERO);
    out.push_str("{i:(resource.int64Amount){value:(int64)");
    write_i64(out, q.value);
    out.push_str(" scale:(resource.Scale)");
    write_i64(out, i64::from(q.scale));
    out.push_str("} d:(resource.infDecAmount){Dec:(*inf.Dec)");
    match &q.dec {
        None => out.push_str("<nil>"),
        Some(d) => {
            out.push_str("{unscaled:(big.Int){neg:(bool)");
            out.push_str(if d.neg { "true" } else { "false" });
            out.push_str(" abs:(big.nat)");
            if d.abs.is_empty() {
                out.push_str("<nil>");
            } else {
                out.push_ascii(b'[');
                for (i, w) in d.abs.iter().enumerate() {
                    if i > 0 {
                        out.push_ascii(b' ');
                    }
                    write_u64(out, *w);
                }
                out.push_ascii(b']');
            }
            out.push_str("} scale:(inf.Scale)");
            write_i64(out, i64::from(d.scale));
            out.push_ascii(b'}');
        }
    }
    out.push_str("} s:(resource.cachedString){str:(string)");
    out.push_str(q.cached);
    out.push_str(" format:(resource.formatCode)");
    write_u64(out, u64::from(q.format as u8));
    out.push_str("} Format:(resource.Format)");
    out.push_str(q.format.name());
    out.push_ascii(b'}');
}

/// `parseQuantityString`: `(positive, num, denom, suffix)`.
fn split(s: &str) -> Option<(bool, &str, &str, &str)> {
    let b = s.as_bytes();
    let end = b.len();
    let mut positive = true;
    let mut pos = 0;
    match b.first() {
        Some(b'-') => {
            positive = false;
            pos = 1;
        }
        Some(b'+') => pos = 1,
        _ => {}
    }
    while b.get(pos) == Some(&b'0') {
        pos += 1;
    }
    if pos >= end {
        return Some((positive, "0", "", ""));
    }
    let digits_end = |from: usize| {
        from + b
            .get(from..)
            .map_or(0, |r| r.iter().take_while(|c| c.is_ascii_digit()).count())
    };
    let i = digits_end(pos);
    if i >= end {
        return Some((positive, s.get(pos..)?, "", ""));
    }
    let num = match s.get(pos..i)? {
        "" => "0",
        n => n,
    };
    pos = i;
    let mut denom = "";
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let i = digits_end(pos);
        if i >= end {
            return Some((positive, num, s.get(pos..)?, ""));
        }
        denom = s.get(pos..i)?;
        pos = i;
    }
    let suffix_start = pos;
    let mut i = pos;
    while b.get(i).is_some_and(|c| b"eEinumkKMGTP".contains(c)) {
        i += 1;
    }
    if matches!(b.get(i), Some(b'-' | b'+')) {
        i += 1;
    }
    if digits_end(i) < end {
        return None;
    }
    Some((positive, num, denom, s.get(suffix_start..)?))
}

/// `quantitySuffixer.interpret`: `(base, exponent, format)`.
fn interpret(suffix: &str) -> Option<(u32, i64, Format)> {
    Some(match suffix {
        "" => (10, 0, Format::DecimalSI),
        "n" => (10, -9, Format::DecimalSI),
        "u" => (10, -6, Format::DecimalSI),
        "m" => (10, -3, Format::DecimalSI),
        "k" => (10, 3, Format::DecimalSI),
        "M" => (10, 6, Format::DecimalSI),
        "G" => (10, 9, Format::DecimalSI),
        "T" => (10, 12, Format::DecimalSI),
        "P" => (10, 15, Format::DecimalSI),
        "E" => (10, 18, Format::DecimalSI),
        "Ki" => (2, 10, Format::BinarySI),
        "Mi" => (2, 20, Format::BinarySI),
        "Gi" => (2, 30, Format::BinarySI),
        "Ti" => (2, 40, Format::BinarySI),
        "Pi" => (2, 50, Format::BinarySI),
        "Ei" => (2, 60, Format::BinarySI),
        _ => {
            let rest = suffix
                .strip_prefix('e')
                .or_else(|| suffix.strip_prefix('E'))?;
            (10, go_parse_i64(rest)?, Format::DecimalExponent)
        }
    })
}

/// `strconv.ParseInt(s, 10, 64)`.
fn go_parse_i64(s: &str) -> Option<i64> {
    let (neg, digits) = match s.as_bytes() {
        [b'-', d @ ..] => (true, d),
        [b'+', d @ ..] | d => (false, d),
    };
    if digits.is_empty() {
        return None;
    }
    let mut v: i128 = 0;
    for &c in digits {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(i128::from(c - b'0'))?;
        if v > i128::from(i64::MAX) + 1 {
            return None;
        }
    }
    i64::try_from(if neg { -v } else { v }).ok()
}

/// `ParseQuantity(text)` keeping upstream's internal representation. `text`
/// is a `String()` value, so it is its own canonical form.
pub(super) fn parse(text: &str) -> Option<GoQuantity<'_>> {
    if text.is_empty() {
        return None;
    }
    if text == "0" {
        return Some(GoQuantity {
            value: 0,
            scale: 0,
            dec: None,
            cached: text,
            format: Format::DecimalSI,
        });
    }
    let (positive, num, denom, suffix) = split(text)?;
    let (base, exponent, format) = interpret(suffix)?;
    let exponent = exponent.clamp(i64::from(i32::MIN), 2 * i64::from(i32::MAX));

    let digits = i64::try_from(num.len() + denom.len()).ok()?;
    let (precision, scale, mantissa) = if format == Format::BinarySI {
        if denom.is_empty() {
            // `15 - len(num) - int32(float32(exponent)*3/10) - 1` (exponent 10..60).
            (
                15 - digits - exponent * 3 / 10 - 1,
                0,
                1_i64.checked_shl(u32::try_from(exponent).ok()?)?,
            )
        } else {
            (-1, 0, 1)
        }
    } else {
        (
            i64::try_from(MAX_INT64_FACTORS).ok()? - digits,
            saturate_i32(exponent - i64::try_from(denom.len()).ok()?),
            1,
        )
    };

    if precision >= 0 && scale >= NANO {
        // Non-negative precision bounds the combined digits to the int64 fast
        // path. Keep the sign and both slices in one stack buffer.
        let mut buf = [0_u8; MAX_INT64_FACTORS + 1];
        let signed = buf.get_mut(..=num.len() + denom.len())?;
        let (sign, rest) = signed.split_first_mut()?;
        *sign = if positive { b'+' } else { b'-' };
        let (whole, fraction) = rest.split_at_mut_checked(num.len())?;
        whole.copy_from_slice(num.as_bytes());
        fraction.copy_from_slice(denom.as_bytes());
        let shifted = core::str::from_utf8(signed).ok()?;
        if let Some(value) = go_parse_i64(shifted).and_then(|v| v.checked_mul(mantissa)) {
            return Some(GoQuantity {
                value,
                scale,
                dec: None,
                cached: text,
                format,
            });
        }
    }
    let (dec, format) = slow_path(!positive, num, denom, base, exponent, format)?;
    Some(GoQuantity {
        value: 0,
        scale: 0,
        dec: Some(dec),
        cached: text,
        format,
    })
}

/// `narrowScale`.
fn saturate_i32(v: i64) -> i32 {
    i32::try_from(v).unwrap_or(if v < 0 { i32::MIN } else { i32::MAX })
}

/// The `inf.Dec` branch of `ParseQuantity`.
fn slow_path(
    neg: bool,
    num: &str,
    denom: &str,
    base: u32,
    exponent: i64,
    mut format: Format,
) -> Option<(GoDec, Format)> {
    // `decFromDigits`: the leading significant digits, rounded away from zero.
    let max_digits = if base == 2 {
        MAX_BINARY_SIGNIFICANT_DIGITS
    } else {
        MAX_SIGNIFICANT_DIGITS
    };
    let mut unscaled = Nat::default();
    let mut scale = i64::try_from(denom.len()).ok()?;
    let mut inexact = false;
    let significant = num.bytes().chain(denom.bytes()).skip_while(|&c| c == b'0');
    for (i, c) in significant.enumerate() {
        let digit = u32::from(c.checked_sub(b'0')?);
        if i < max_digits {
            unscaled.mul_add(10, digit);
        } else {
            scale -= 1;
            inexact |= digit != 0;
        }
    }
    if inexact {
        unscaled.mul_add(1, 1);
    }
    if base == 10 {
        scale = -i64::from(saturate_i32(exponent - scale));
    } else {
        unscaled.shl(u32::try_from(exponent).ok()?);
    }
    // `AsScale(Nano)`: round digits below 1n away from zero; a larger scale is
    // kept as it is.
    if !unscaled.is_zero() && scale > 9 {
        let mut inexact = false;
        while scale > 9 && !unscaled.is_zero() {
            inexact |= unscaled.div_small(10) != 0;
            scale -= 1;
        }
        scale = 9;
        if inexact {
            unscaled.mul_add(1, 1);
        }
    }
    if format == Format::BinarySI && !unscaled.is_zero() {
        // Here `0 <= scale <= 9`. A larger amount than 2^63 - 1 is replaced by
        // it (`amount.Set`, which also copies scale 0).
        let mut unit = Nat::from_u64(1);
        let mut max = Nat::from_u64(u64::MAX >> 1);
        for _ in 0..scale {
            unit.mul_add(10, 0);
            max.mul_add(10, 0);
        }
        if unscaled.cmp(&max) == Ordering::Greater {
            unscaled = Nat::from_u64(u64::MAX >> 1);
            scale = 0;
        } else if unscaled.cmp(&unit) == Ordering::Less {
            // 0 < amount < 1 is printed as DecimalSI.
            format = Format::DecimalSI;
        }
    }
    let dec = GoDec {
        neg: neg && !unscaled.is_zero(),
        abs: unscaled.words(),
        scale: i32::try_from(scale).ok()?,
    };
    Some((dec, format))
}

/// Minimal unsigned big integer (little-endian `u32` limbs, normalised).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Nat(Vec<u32>);

impl Nat {
    fn from_u64(v: u64) -> Self {
        let mut n = Self(vec![lo32(v), hi32(v)]);
        n.normalize();
        n
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn normalize(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    /// `self = self * m + a`.
    fn mul_add(&mut self, m: u32, a: u32) {
        let mut carry = u64::from(a);
        for limb in &mut self.0 {
            let v = u64::from(*limb) * u64::from(m) + carry;
            *limb = lo32(v);
            carry = v >> 32;
        }
        if carry != 0 {
            self.0.push(lo32(carry));
        }
        self.normalize();
    }

    /// `self <<= bits`.
    fn shl(&mut self, bits: u32) {
        if self.is_zero() {
            return;
        }
        let limbs = usize::try_from(bits / 32).unwrap_or(0);
        let rem = bits % 32;
        let mut out = vec![0_u32; limbs];
        let mut carry = 0_u32;
        for &limb in &self.0 {
            let v = (u64::from(limb) << rem) | u64::from(carry);
            out.push(lo32(v));
            carry = hi32(v);
        }
        if carry != 0 {
            out.push(carry);
        }
        self.0 = out;
        self.normalize();
    }

    /// `self /= d`, returning the remainder.
    fn div_small(&mut self, d: u32) -> u32 {
        let mut rem = 0_u64;
        for limb in self.0.iter_mut().rev() {
            let v = (rem << 32) | u64::from(*limb);
            *limb = lo32(v / u64::from(d));
            rem = v % u64::from(d);
        }
        self.normalize();
        lo32(rem)
    }

    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }

    /// `big.nat` words (`uint64`, little-endian).
    fn words(&self) -> Vec<u64> {
        self.0
            .chunks(2)
            .map(|c| match *c {
                [lo, hi] => u64::from(lo) | (u64::from(hi) << 32),
                [lo] => u64::from(lo),
                _ => 0,
            })
            .collect()
    }
}

#[inline]
fn lo32(v: u64) -> u32 {
    u32::try_from(v & 0xffff_ffff).unwrap_or(0)
}

#[inline]
fn hi32(v: u64) -> u32 {
    u32::try_from(v >> 32).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(text: &str) -> String {
        let mut s = String::new();
        write(&mut s, text);
        s
    }

    /// Vectors from upstream v1.38.0 `dump.ForHash` over
    /// `ParseQuantity(q.String())` (see also `../testdata/golden.json`):
    /// `(text, value, scale, dec, formatCode, Format)`.
    #[test]
    fn renders_upstream_internal_representation() {
        const NIL: &str = "<nil>";
        for (text, value, scale, dec, code, format) in [
            ("0", 0, 0, NIL, 3, "DecimalSI"),
            ("+1", 1, 0, NIL, 3, "DecimalSI"),
            ("100m", 100, -3, NIL, 3, "DecimalSI"),
            ("1Gi", 1 << 30, 0, NIL, 2, "BinarySI"),
            ("1536Mi", 1_610_612_736, 0, NIL, 2, "BinarySI"),
            ("-1536Mi", -1_610_612_736, 0, NIL, 2, "BinarySI"),
            ("1e3", 1, 3, NIL, 1, "DecimalExponent"),
            ("1e21", 1, 21, NIL, 1, "DecimalExponent"),
            (
                "10e2147483646",
                10,
                2_147_483_646,
                NIL,
                1,
                "DecimalExponent",
            ),
            ("9223372036854775807", i64::MAX, 0, NIL, 3, "DecimalSI"),
            ("-9223372036854775808", i64::MIN, 0, NIL, 3, "DecimalSI"),
            (
                "1Ei",
                0,
                0,
                "{unscaled:(big.Int){neg:(bool)false abs:(big.nat)[1152921504606846976]} \
                 scale:(inf.Scale)0}",
                2,
                "BinarySI",
            ),
            (
                "-1Ei",
                0,
                0,
                "{unscaled:(big.Int){neg:(bool)true abs:(big.nat)[1152921504606846976]} \
                 scale:(inf.Scale)0}",
                2,
                "BinarySI",
            ),
            (
                "123456789012345678901",
                0,
                0,
                "{unscaled:(big.Int){neg:(bool)false abs:(big.nat)[12776324570088369205 6]} \
                 scale:(inf.Scale)0}",
                3,
                "DecimalSI",
            ),
            (
                "123456789012345678901234567900k",
                0,
                0,
                "{unscaled:(big.Int){neg:(bool)false abs:(big.nat)[5097733592125636886 669260594]} \
                 scale:(inf.Scale)-4}",
                3,
                "DecimalSI",
            ),
        ] {
            assert_eq!(
                render(text),
                format!(
                    "{{i:(resource.int64Amount){{value:(int64){value} \
                     scale:(resource.Scale){scale}}} d:(resource.infDecAmount){{Dec:(*inf.Dec){dec}}} \
                     s:(resource.cachedString){{str:(string){text} \
                     format:(resource.formatCode){code}}} Format:(resource.Format){format}}}"
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn nat_arithmetic() {
        let mut n = Nat::from_u64(1);
        n.shl(60);
        for _ in 0..9 {
            n.mul_add(10, 0);
        }
        assert_eq!(n.words(), vec![0, 62_500_000]);
        let mut m = Nat::from_u64(1001);
        assert_eq!(m.div_small(10), 1);
        assert_eq!(m, Nat::from_u64(100));
        assert_eq!(Nat::from_u64(0).words(), Vec::<u64>::new());
    }
}
