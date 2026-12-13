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
//! (`i int64Amount`, `d infDecAmount{*inf.Dec}`, `s string`, `Format`)
//! instead of calling `String()`, so this module re-derives them with a
//! port of `ParseQuantity` (`quantity.go:278-392`) that keeps the internal
//! representation: the `int64Amount` fast path with its "canonical input"
//! string cache, and the `inf.Dec` slow path (`big.Int` words + scale).

use core::cmp::Ordering;

use super::{SpewSink, write_i64, write_u64};

/// `resource.Format` constants.
const DECIMAL_SI: &str = "DecimalSI";
const BINARY_SI: &str = "BinarySI";
const DECIMAL_EXPONENT: &str = "DecimalExponent";

/// `resource.Nano` (`-9`): the finest scale `ParseQuantity` keeps.
const NANO: i32 = -9;
/// `maxInt64Factors`.
const MAX_INT64_FACTORS: i64 = 18;
/// Stack buffer capacity for the `int64Amount` fast path (`precision >= 0`
/// guarantees `num.len() + denom.len() <= MAX_INT64_FACTORS`).
const MAX_FAST_DIGITS: usize = 18;
const _: () = assert!(MAX_FAST_DIGITS == 18);
/// Bound on the decimal shifts the slow path may materialise (canonical
/// quantities need at most a few dozen; anything larger is rejected by the
/// API server long before it reaches a template).
const MAX_SHIFT: u32 = 4096;

/// The in-memory Go `Quantity` value.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct GoQuantity<'a> {
    /// `i.value`.
    value: i64,
    /// `i.scale`.
    scale: i32,
    /// `d.Dec` (`None` = nil pointer).
    dec: Option<GoDec>,
    /// `s` (the cached input string, or empty).
    cached: &'a str,
    /// `Format`.
    format: &'static str,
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
    format: "",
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
    out.push_str("} s:(string)");
    out.push_str(q.cached);
    out.push_str(" Format:(resource.Format)");
    out.push_str(q.format);
    out.push_ascii(b'}');
}

/// `parseQuantityString`: `(positive, value, num, denom, suffix)`.
fn split(s: &str) -> Option<(bool, &str, &str, &str, &str)> {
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
        return Some((positive, "0", "0", "", ""));
    }
    let digits_end = |from: usize| {
        from + b
            .get(from..)
            .map_or(0, |r| r.iter().take_while(|c| c.is_ascii_digit()).count())
    };
    let i = digits_end(pos);
    if i >= end {
        return Some((positive, s, s.get(pos..)?, "", ""));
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
            return Some((positive, s, num, s.get(pos..)?, ""));
        }
        denom = s.get(pos..i)?;
        pos = i;
    }
    let value = s.get(..pos)?;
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
    Some((positive, value, num, denom, s.get(suffix_start..)?))
}

/// `quantitySuffixer.interpret`: `(base, exponent, format)`.
fn interpret(suffix: &str) -> Option<(u32, i32, &'static str)> {
    Some(match suffix {
        "" => (10, 0, DECIMAL_SI),
        "n" => (10, -9, DECIMAL_SI),
        "u" => (10, -6, DECIMAL_SI),
        "m" => (10, -3, DECIMAL_SI),
        "k" => (10, 3, DECIMAL_SI),
        "M" => (10, 6, DECIMAL_SI),
        "G" => (10, 9, DECIMAL_SI),
        "T" => (10, 12, DECIMAL_SI),
        "P" => (10, 15, DECIMAL_SI),
        "E" => (10, 18, DECIMAL_SI),
        "Ki" => (2, 10, BINARY_SI),
        "Mi" => (2, 20, BINARY_SI),
        "Gi" => (2, 30, BINARY_SI),
        "Ti" => (2, 40, BINARY_SI),
        "Pi" => (2, 50, BINARY_SI),
        "Ei" => (2, 60, BINARY_SI),
        _ => {
            let rest = suffix
                .strip_prefix('e')
                .or_else(|| suffix.strip_prefix('E'))?;
            // Upstream parses an int64 and keeps its low 32 bits.
            let [b0, b1, b2, b3, ..] = go_parse_i64(rest)?.to_le_bytes();
            (10, i32::from_le_bytes([b0, b1, b2, b3]), DECIMAL_EXPONENT)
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

/// `ParseQuantity(text)` keeping upstream's internal representation.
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
            format: DECIMAL_SI,
        });
    }
    let (positive, value, num, denom, suffix) = split(text)?;
    let (base, exponent, format) = interpret(suffix)?;

    let digits = i64::try_from(num.len() + denom.len()).ok()?;
    let (precision, mut scale, mantissa) = if format == BINARY_SI {
        if exponent >= 0 && denom.is_empty() {
            // `15 - len(num) - int32(float32(exponent)*3/10) - 1` (exponent 10..60).
            let n = i64::try_from(num.len()).ok()?;
            (
                15 - n - i64::from(exponent) * 3 / 10 - 1,
                0,
                1_i64.checked_shl(exponent.unsigned_abs())?,
            )
        } else {
            (-1, 0, 1)
        }
    } else {
        (MAX_INT64_FACTORS - digits, exponent, 1)
    };

    if precision >= 0 {
        scale = scale.wrapping_sub(i32::try_from(denom.len()).ok()?);
        if scale >= NANO {
            let total = num.len() + denom.len();
            let mut buf = [0_u8; MAX_FAST_DIGITS];
            if let Some(dst) = buf.get_mut(..total) {
                if let Some(a) = dst.get_mut(..num.len()) {
                    a.copy_from_slice(num.as_bytes());
                }
                if let Some(b) = dst.get_mut(num.len()..) {
                    b.copy_from_slice(denom.as_bytes());
                }
                let shifted = core::str::from_utf8(dst).ok()?;
                let v = go_parse_i64(shifted)?;
                if let Some(result) = v.checked_mul(mantissa) {
                    let result = if positive { result } else { -result };
                    let canonical = if format == BINARY_SI {
                        exponent % 10 == 0 && v & 0x07 != 0
                    } else {
                        scale % 3 == 0 && !shifted.ends_with("000") && !shifted.starts_with('0')
                    };
                    return Some(GoQuantity {
                        value: result,
                        scale,
                        dec: None,
                        cached: if canonical { text } else { "" },
                        format,
                    });
                }
            }
        }
    }
    slow_path(value, base, exponent, format)
}

/// The `inf.Dec` branch of `ParseQuantity` (`quantity.go:350-391`).
fn slow_path(
    value: &str,
    base: u32,
    exponent: i32,
    mut format: &'static str,
) -> Option<GoQuantity<'static>> {
    // `amount.SetString(value)`: sign, digits with an optional '.', scale =
    // digits after the point.
    let (neg, body) = match value.as_bytes().first() {
        Some(b'-') => (true, value.get(1..)?),
        Some(b'+') => (false, value.get(1..)?),
        _ => (false, value),
    };
    let mut unscaled = Nat::default();
    let mut frac_digits: i64 = 0;
    let mut seen_point = false;
    let mut any_digit = false;
    for c in body.bytes() {
        match c {
            b'.' if !seen_point => seen_point = true,
            b'0'..=b'9' => {
                any_digit = true;
                unscaled.mul_add(10, u32::from(c - b'0'));
                if seen_point {
                    frac_digits += 1;
                }
            }
            _ => return None,
        }
    }
    if !any_digit {
        return None;
    }
    let mut scale = frac_digits;
    if base == 10 {
        scale -= i64::from(exponent);
    } else {
        unscaled.shl(exponent.unsigned_abs());
    }
    if !unscaled.is_zero() {
        // `amount.Round(amount, Nano.infScale(), inf.RoundUp)` on |amount|.
        if scale < 9 {
            let k = u32::try_from(9 - scale).ok().filter(|&k| k <= MAX_SHIFT)?;
            for _ in 0..k {
                unscaled.mul_add(10, 0);
            }
        } else if scale > 9 {
            let k = u32::try_from(scale - 9).ok().filter(|&k| k <= MAX_SHIFT)?;
            let mut inexact = false;
            for _ in 0..k {
                inexact |= unscaled.div_small(10) != 0;
            }
            if inexact {
                unscaled.mul_add(1, 1);
            }
        }
        scale = 9;
    }
    if format == BINARY_SI && !unscaled.is_zero() {
        // Here `scale == 9`. `maxAllowed` is (2^63 - 1) at scale 0: a larger
        // amount is replaced by it (`amount.Set`, which also copies scale 0).
        let mut max_nanos = Nat::from_u64(u64::MAX >> 1);
        for _ in 0..9 {
            max_nanos.mul_add(10, 0);
        }
        if unscaled.cmp(&max_nanos) == Ordering::Greater {
            unscaled = Nat::from_u64(u64::MAX >> 1);
            scale = 0;
        } else if unscaled.cmp(&Nat::from_u64(1_000_000_000)) == Ordering::Less {
            // 0 < amount < 1 is printed as DecimalSI.
            format = DECIMAL_SI;
        }
    }
    Some(GoQuantity {
        value: 0,
        scale: 0,
        dec: Some(GoDec {
            neg: neg && !unscaled.is_zero(),
            abs: unscaled.words(),
            scale: i32::try_from(scale).ok()?,
        }),
        cached: "",
        format,
    })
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

    /// Spot vectors from upstream `dump.ForHash` (see `../testdata/golden.json`).
    #[test]
    fn renders_upstream_internal_representation() {
        assert_eq!(
            render("100m"),
            "{i:(resource.int64Amount){value:(int64)100 scale:(resource.Scale)-3} \
             d:(resource.infDecAmount){Dec:(*inf.Dec)<nil>} s:(string)100m \
             Format:(resource.Format)DecimalSI}"
        );
        assert_eq!(
            render("1Ei"),
            "{i:(resource.int64Amount){value:(int64)0 scale:(resource.Scale)0} \
             d:(resource.infDecAmount){Dec:(*inf.Dec){unscaled:(big.Int){neg:(bool)false \
             abs:(big.nat)[0 62500000]} scale:(inf.Scale)9}} s:(string) \
             Format:(resource.Format)BinarySI}"
        );
        // "1536Mi" is canonical but `1536 & 7 == 0`: upstream does not cache it.
        assert_eq!(parse("1536Mi").map(|q| q.cached), Some(""));
        assert_eq!(parse("1Gi").map(|q| q.cached), Some("1Gi"));
        assert_eq!(parse("0").map(|q| q.format), Some(DECIMAL_SI));
        assert_eq!(parse("1e3").map(|q| (q.value, q.scale)), Some((1, 3)));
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
