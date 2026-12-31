//! `resource.Quantity` parsing, canonical formatting, comparison and
//! arithmetic, ported from `k8s.io/apimachinery/pkg/api/resource`
//! (`ParseQuantity`, `CanonicalizeBytes`, `String`, `Cmp`, `Add`, `Sub`,
//! `Value`, `MilliValue`).
//!
//! This is the Kubernetes v1.38 behaviour (`k8s.io/apimachinery` v0.38.0).
//! Upstream keeps a parsed amount (`int64Amount` fast path or `inf.Dec` slow
//! path) plus its string. `ParseQuantity` keeps the *input* verbatim when it
//! is already in "canonical form" by its own (quirky) test, so `"+1"`,
//! `"010"` and `"1.G"` round-trip unchanged while `"0.5"` becomes `"500m"`
//! and `"1024Mi"` becomes `"1Gi"`. Both wire encoders emit `String()`.
//!
//! The text always describes the value: an exponent without a suffix in the
//! quantity's format (`"1000E"` = `10^21`, or `1024Ei` = `2^70` from
//! arithmetic) is written in exponent notation (`"1e21"`). Up to v1.37 it was
//! silently dropped.
//!
//! Every quantity is an exact multiple of `1n` (parsing rounds up to nano) with
//! at most 29 parsed significant digits, so comparisons and the integer
//! accessors run on an allocation-free `i128` count of nano-units for every
//! value below ~1.7e29; only astronomically large values fall back to a
//! symbolic big decimal (`digits × 10^exp`), which also keeps `"1e400"` at
//! O(input).
//!
//! [`Quantity::as_milli_i64`] / [`Quantity::as_bytes_i64`] round away from
//! zero like upstream, and return `None` where upstream saturates because the
//! result does not fit `i64`.

use std::cmp::Ordering;
use std::fmt::{self, Write as _};
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use super::error::Error;

/// `ParseQuantity` failure (upstream error variables).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuantityError {
    /// `ErrFormatWrong`: does not match `^([+-]?[0-9.]+)([eEinumkKMGTP]*[-+]?[0-9]*)$`.
    FormatWrong,
    /// `ErrNumeric`: numeric part unusable.
    Numeric,
    /// `ErrSuffix`: unknown suffix or unusable exponent.
    Suffix,
}

const _: () = assert!(core::mem::size_of::<QuantityError>() == 1);

impl fmt::Display for QuantityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            QuantityError::FormatWrong => {
                "quantities must match the regular expression \
                 '^([+-]?[0-9.]+)([eEinumkKMGTP]*[-+]?[0-9]*)$'"
            }
            QuantityError::Numeric => "unable to parse numeric part of quantity",
            QuantityError::Suffix => "unable to parse quantity's suffix",
        })
    }
}

impl std::error::Error for QuantityError {}

/// `resource.Format`: how a quantity prefers to be printed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Format {
    /// `DecimalExponent`: `12e6`.
    DecimalExponent,
    /// `BinarySI`: `5Gi`.
    BinarySI,
    /// `DecimalSI`: `5G` (the format of the zero value and of plain numbers).
    #[default]
    DecimalSI,
}

/// Result of [`parse`]: the `String()` output and the stored format.
struct Parsed {
    repr: String,
    format: Format,
}

struct Parts<'a> {
    positive: bool,
    value: &'a [u8],
    num: &'a [u8],
    denom: &'a [u8],
    suffix: &'a [u8],
    /// `num` has no digit in the input and was defaulted to `"0"`.
    defaulted_num: bool,
}

#[inline]
fn sub(s: &[u8], from: usize, to: usize) -> &[u8] {
    s.get(from..to).unwrap_or_default()
}

#[inline]
fn digits_end(s: &[u8], from: usize) -> usize {
    from + s
        .get(from..)
        .map_or(0, |r| r.iter().take_while(|c| c.is_ascii_digit()).count())
}

/// `parseQuantityString`.
fn split(s: &[u8]) -> Result<Parts<'_>, QuantityError> {
    let end = s.len();
    let mut positive = true;
    let mut pos = 0;
    match s.first() {
        Some(b'-') => {
            positive = false;
            pos = 1;
        }
        Some(b'+') => pos = 1,
        _ => {}
    }
    // Strip leading zeros.
    let first = pos;
    loop {
        match s.get(pos) {
            None => {
                return Ok(Parts {
                    positive,
                    value: b"0",
                    num: b"0",
                    denom: b"",
                    suffix: b"",
                    defaulted_num: pos == first,
                });
            }
            Some(b'0') => pos += 1,
            Some(_) => break,
        }
    }
    let saw_zeros = pos > first;
    // Numerator.
    let i = digits_end(s, pos);
    if i >= end {
        return Ok(Parts {
            positive,
            value: s,
            num: sub(s, pos, end),
            denom: b"",
            suffix: b"",
            defaulted_num: false,
        });
    }
    let num: &[u8] = if i == pos { b"0" } else { sub(s, pos, i) };
    let defaulted_num = i == pos && !saw_zeros;
    pos = i;
    // Denominator.
    let mut denom: &[u8] = b"";
    if s.get(pos) == Some(&b'.') {
        pos += 1;
        let i = digits_end(s, pos);
        if i >= end {
            return Ok(Parts {
                positive,
                value: s,
                num,
                denom: sub(s, pos, end),
                suffix: b"",
                defaulted_num,
            });
        }
        denom = sub(s, pos, i);
        pos = i;
    }
    let value = sub(s, 0, pos);
    // Suffix: letters, an optional sign, then digits.
    let suffix_start = pos;
    let mut i = pos;
    while s.get(i).is_some_and(|c| b"eEinumkKMGTP".contains(c)) {
        i += 1;
    }
    if matches!(s.get(i), Some(b'-' | b'+')) {
        i += 1;
    }
    let i = digits_end(s, i);
    if i < end {
        return Err(QuantityError::FormatWrong);
    }
    Ok(Parts {
        positive,
        value,
        num,
        denom,
        suffix: sub(s, suffix_start, end),
        defaulted_num,
    })
}

/// `strconv.ParseInt(s, 10, 64)`.
fn go_parse_i64(s: &[u8]) -> Option<i64> {
    let (neg, digits) = match s {
        [b'-', d @ ..] => (true, d),
        [b'+', d @ ..] | d => (false, d),
    };
    if digits.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for &c in digits {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
    }
    if neg {
        match i64::try_from(v) {
            Ok(n) => Some(-n),
            Err(_) if v == i64::MIN.unsigned_abs() => Some(i64::MIN),
            Err(_) => None,
        }
    } else {
        i64::try_from(v).ok()
    }
}

/// `quantitySuffixer.interpret`: `(base, exponent, format)`.
fn interpret(suffix: &[u8]) -> Option<(u32, i64, Format)> {
    use Format::{BinarySI, DecimalExponent, DecimalSI};
    Some(match suffix {
        b"" => (10, 0, DecimalSI),
        b"n" => (10, -9, DecimalSI),
        b"u" => (10, -6, DecimalSI),
        b"m" => (10, -3, DecimalSI),
        b"k" => (10, 3, DecimalSI),
        b"M" => (10, 6, DecimalSI),
        b"G" => (10, 9, DecimalSI),
        b"T" => (10, 12, DecimalSI),
        b"P" => (10, 15, DecimalSI),
        b"E" => (10, 18, DecimalSI),
        b"Ki" => (2, 10, BinarySI),
        b"Mi" => (2, 20, BinarySI),
        b"Gi" => (2, 30, BinarySI),
        b"Ti" => (2, 40, BinarySI),
        b"Pi" => (2, 50, BinarySI),
        b"Ei" => (2, 60, BinarySI),
        [b'e' | b'E', rest @ ..] => (10, go_parse_i64(rest)?, DecimalExponent),
        _ => return None,
    })
}

/// `quantitySuffixer.constructBytes` for base 10. `DecimalSI` has suffixes
/// from `n` to `E` only; any other exponent falls back to `e<exponent>`.
fn push_decimal_suffix(out: &mut String, exponent: i32, format: Format) {
    if exponent == 0 {
        return;
    }
    let si = match exponent {
        -9 => "n",
        -6 => "u",
        -3 => "m",
        3 => "k",
        6 => "M",
        9 => "G",
        12 => "T",
        15 => "P",
        18 => "E",
        _ => "",
    };
    if format == Format::DecimalExponent || si.is_empty() {
        out.push('e');
        let _ = write!(out, "{exponent}").ok();
    } else {
        out.push_str(si);
    }
}

/// The largest multiple of three not above `e`, within a `Scale` (`int32`),
/// as `AsCanonicalBytes` picks it. Exponents next to `i32::MIN` that have no
/// such multiple stay as they are.
fn si_exponent(e: i64) -> i32 {
    i32::try_from(e - e.rem_euclid(3)).unwrap_or(if e > 0 {
        i32::MAX - 1
    } else {
        i32::try_from(e).unwrap_or(i32::MIN)
    })
}

/// `AsCanonicalBytes` plus suffix: `±digits × 10^e`, where `digits` (non-empty
/// values `0..=9`) has no trailing zero.
fn canonical_decimal(negative: bool, digits: &[u8], e: i64, format: Format) -> String {
    let exponent = si_exponent(e);
    let zeros = usize::try_from(e - i64::from(exponent)).unwrap_or(0);
    let mut s = String::with_capacity(digits.len() + zeros + 8);
    if negative {
        s.push('-');
    }
    s.extend(digits.iter().map(|&d| char::from(b'0' + d)));
    s.extend(std::iter::repeat_n('0', zeros));
    push_decimal_suffix(&mut s, exponent, format);
    s
}

/// Holds most quantity texts (`"1500m"`, `"15828Ki"`) without growing.
const SHORT_TEXT: usize = 8;

/// Appends `v` without a temporary string: usage metrics format two
/// quantities per container on every request.
fn push_integer(out: &mut String, v: u128) {
    // Writing to a `String` cannot fail.
    let _ = write!(out, "{v}").ok();
}

/// `binSuffixes.constructBytes(2, exponent*10)`: `None` past `Ei`.
fn binary_suffix(e: u32) -> Option<&'static str> {
    Some(match e {
        0 => "",
        1 => "Ki",
        2 => "Mi",
        3 => "Gi",
        4 => "Ti",
        5 => "Pi",
        6 => "Ei",
        _ => return None,
    })
}

/// Base-1024 canonical form of a non-zero integer (`AsCanonicalBase1024Bytes`),
/// or `None` when its power of 1024 is past `Ei` and has no suffix.
fn base1024(v: i128) -> Option<String> {
    let mut a = v.unsigned_abs();
    let mut e = 0;
    while a >= 1024 && a.is_multiple_of(1024) {
        a /= 1024;
        e += 1;
    }
    let suffix = binary_suffix(e)?;
    let mut s = String::with_capacity(SHORT_TEXT);
    if v < 0 {
        s.push('-');
    }
    push_integer(&mut s, a);
    s.push_str(suffix);
    Some(s)
}

/// `CanonicalizeBytes` for the `int64Amount` fast path.
fn canonical_i64(value: i64, scale: i32, format: Format) -> String {
    if value == 0 {
        return "0".to_owned();
    }
    let mut format = format;
    if format == Format::BinarySI {
        // The fast path only produces BinarySI with scale 0.
        let v = i128::from(value);
        if scale == 0 && !(-1024 < v && v < 1024) {
            // |v| <= 2^63, so the power of 1024 is at most `Ei`.
            if let Some(s) = base1024(v) {
                return s;
            }
        }
        format = Format::DecimalSI;
    }
    let mut amount = value.unsigned_abs();
    let mut e = i64::from(scale);
    while amount.is_multiple_of(10) {
        amount /= 10;
        e += 1;
    }
    let exponent = si_exponent(e);
    let mut s = String::with_capacity(SHORT_TEXT);
    if value < 0 {
        s.push('-');
    }
    push_integer(&mut s, u128::from(amount));
    for _ in i64::from(exponent)..e {
        s.push('0');
    }
    push_decimal_suffix(&mut s, exponent, format);
    s
}

/// Magnitude `digits × 10^-scale` (`digits` most significant first, no leading zeros;
/// empty means zero).
struct BigDec {
    digits: Vec<u8>,
    scale: i64,
}

/// `maxSignificantDigits`: what `ParseQuantity` keeps of a `DecimalSI` or
/// `DecimalExponent` quantity. Also `maxScaleGap`: how many orders of magnitude
/// apart two operands of an addition may be.
const MAX_SIGNIFICANT_DIGITS: usize = 29;
/// `maxBinarySISignificantDigits`.
const MAX_BINARY_SIGNIFICANT_DIGITS: usize = 70;

impl BigDec {
    /// `inf.Dec.SetString` on `[sign]digits[.digits]` (the sign is handled by the caller).
    fn parse(value: &[u8]) -> Self {
        let mut digits = Vec::with_capacity(value.len());
        let mut frac = 0i64;
        let mut seen_dot = false;
        for &c in value {
            match c {
                b'0'..=b'9' => {
                    if !(digits.is_empty() && c == b'0') {
                        digits.push(c - b'0');
                    }
                    if seen_dot {
                        frac += 1;
                    }
                }
                b'.' => seen_dot = true,
                _ => {}
            }
        }
        Self {
            digits,
            scale: frac,
        }
    }

    /// `decFromDigits`: at most `max` significant digits, rounded away from
    /// zero.
    fn from_digits(num: &[u8], denom: &[u8], max: usize) -> Self {
        let digits: Vec<u8> = num
            .iter()
            .chain(denom)
            .map(|c| c - b'0')
            .skip_while(|&d| d == 0)
            .collect();
        let mut d = Self {
            scale: i64::try_from(denom.len()).unwrap_or(i64::MAX),
            digits,
        };
        if let Some(dropped) = d.digits.len().checked_sub(max) {
            let dropped = i64::try_from(dropped).unwrap_or(i64::MAX);
            d.round_up_to(d.scale.saturating_sub(dropped));
        }
        d
    }

    fn is_zero(&self) -> bool {
        self.digits.is_empty()
    }

    /// Whether the unscaled magnitude (with its sign) fits an `int64`.
    fn unscaled_fits_i64(&self, negative: bool) -> bool {
        let mut v: i64 = 0;
        for &d in &self.digits {
            let d = i64::from(if negative {
                -i8::try_from(d).unwrap_or(0)
            } else {
                i8::try_from(d).unwrap_or(0)
            });
            match v.checked_mul(10).and_then(|v| v.checked_add(d)) {
                Some(n) => v = n,
                None => return false,
            }
        }
        true
    }

    /// Multiplies by `2^e`.
    fn shl(&mut self, mut e: u32) {
        while e > 0 && !self.is_zero() {
            let k = e.min(32);
            e -= k;
            let m = 1u64 << k;
            let mut carry = 0u64;
            for d in self.digits.iter_mut().rev() {
                let x = u64::from(*d) * m + carry;
                *d = (x % 10) as u8;
                carry = x / 10;
            }
            if carry > 0 {
                let mut head = Vec::with_capacity(self.digits.len() + 20);
                while carry > 0 {
                    head.push((carry % 10) as u8);
                    carry /= 10;
                }
                head.reverse();
                head.extend_from_slice(&self.digits);
                self.digits = head;
            }
        }
    }

    /// `Round(x, scale, inf.RoundUp)` on a non-zero magnitude: away from zero.
    fn round_up_to(&mut self, scale: i64) {
        if self.scale <= scale {
            return;
        }
        let drop = self.scale.saturating_sub(scale);
        self.scale = scale;
        let keep = usize::try_from(drop)
            .ok()
            .and_then(|d| self.digits.len().checked_sub(d))
            .unwrap_or(0);
        if keep == 0 {
            // Every digit is below one unit: RoundUp makes it exactly one.
            self.digits = vec![1];
            return;
        }
        let inexact = self
            .digits
            .get(keep..)
            .is_some_and(|t| t.iter().any(|&d| d != 0));
        self.digits.truncate(keep);
        if inexact {
            let mut carry = true;
            for d in self.digits.iter_mut().rev() {
                if *d == 9 {
                    *d = 0;
                } else {
                    *d += 1;
                    carry = false;
                    break;
                }
            }
            if carry {
                // All nines rolled over: prepend the carry with one rebuild.
                let mut v = Vec::with_capacity(self.digits.len() + 1);
                v.push(1);
                v.extend_from_slice(&self.digits);
                self.digits = v;
            }
        }
    }

    /// Integer part (when it fits `u128`) and whether a non-zero fraction exists.
    fn split_int(&self) -> Option<(u128, bool)> {
        let len = i64::try_from(self.digits.len()).ok()?;
        let int_len = len.saturating_sub(self.scale);
        if int_len > 30 {
            return None;
        }
        let int_digits = usize::try_from(int_len).unwrap_or(0);
        let mut int = 0u128;
        let mut frac = false;
        for (i, &d) in self.digits.iter().enumerate() {
            if i < int_digits {
                int = int * 10 + u128::from(d);
            } else if d != 0 {
                frac = true;
            }
        }
        // `int_len <= 30` bounds the result below 10^30, but stay checked anyway.
        for _ in self.scale..0 {
            int = int.checked_mul(10)?;
        }
        Some((int, frac))
    }

    fn cmp_u64(&self, n: u64) -> Ordering {
        match self.split_int() {
            None => Ordering::Greater,
            Some((int, frac)) => match int.cmp(&u128::from(n)) {
                Ordering::Equal if frac => Ordering::Greater,
                o => o,
            },
        }
    }
}

/// `CanonicalizeBytes` for the `inf.Dec` slow path (`d` non-zero, rounded to
/// nano; a `BinarySI` magnitude is capped at `i64::MAX`).
fn canonical_dec(mut d: BigDec, negative: bool, format: Format) -> String {
    let mut format = format;
    if format == Format::BinarySI {
        if d.cmp_u64(1024) != Ordering::Less {
            if let Some((int, false)) = d.split_int() {
                let v = i128::try_from(int).unwrap_or(i128::MAX);
                if let Some(s) = base1024(if negative { -v } else { v }) {
                    return s;
                }
            }
        }
        // Below 1024, or not an integer ("don't lose precision").
        format = Format::DecimalSI;
    }
    let mut e = -d.scale;
    while d.digits.len() > 1 && d.digits.last() == Some(&0) {
        d.digits.pop();
        e += 1;
    }
    canonical_decimal(negative, &d.digits, e, format)
}

/// `ParseQuantity(s)` followed by `String()`.
fn parse(s: &[u8]) -> Result<Parsed, QuantityError> {
    if s.is_empty() {
        return Err(QuantityError::FormatWrong);
    }
    if s == b"0" {
        return Ok(Parsed {
            repr: "0".to_owned(),
            format: Format::DecimalSI,
        });
    }
    let p = split(s)?;
    let (base, parsed_exponent, format) = interpret(p.suffix).ok_or(QuantityError::Suffix)?;
    // Releases before v1.38 narrowed the exponent to its low 32 bits; what they
    // rejected (`math.MinInt32`) is still rejected, and a zero keeps the
    // narrowed exponent.
    let [b0, b1, b2, b3, ..] = parsed_exponent.to_le_bytes();
    let narrowed = i32::from_le_bytes([b0, b1, b2, b3]);
    let zero = p.num == b"0" && p.denom.iter().all(|&c| c == b'0');
    let exponent = if zero {
        i64::from(narrowed)
    } else {
        parsed_exponent.clamp(i64::from(i32::MIN), 2 * i64::from(i32::MAX))
    };
    let digits = i64::try_from(p.num.len() + p.denom.len()).unwrap_or(i64::MAX);
    let denom_len = i64::try_from(p.denom.len()).unwrap_or(i64::MAX);

    let (precision, scale, mantissa): (i64, i32, i64) = match format {
        // `maxInt64Factors` is 19.
        Format::DecimalExponent | Format::DecimalSI => {
            (19 - digits, saturate_i32(exponent - denom_len), 1)
        }
        // Only binary quantities without a fraction take the fast path; the precision is
        // `15 - len(num) - int32(float32(exponent)*3/10) - 1` (exponents 10..60).
        Format::BinarySI if p.denom.is_empty() => {
            (15 - digits - exponent * 3 / 10 - 1, 0, 1i64 << exponent)
        }
        Format::BinarySI => (-1, 0, 1),
    };

    if precision >= 0 && scale >= -9 {
        if narrowed == i32::MIN && p.denom.is_empty() {
            return Err(QuantityError::Suffix);
        }
        let mut shifted = Vec::with_capacity(p.num.len() + p.denom.len() + 1);
        if !p.positive {
            shifted.push(b'-');
        }
        shifted.extend_from_slice(p.num);
        shifted.extend_from_slice(p.denom);
        if let Some((value, result)) =
            go_parse_i64(&shifted).and_then(|v| Some((v, v.checked_mul(mantissa)?)))
        {
            let verbatim = match format {
                Format::BinarySI => value & 0x07 != 0,
                // Integers with more than 18 digits are always written again.
                _ => {
                    precision > 0
                        && scale % 3 == 0
                        && !shifted.ends_with(b"000")
                        && shifted.get(usize::from(!p.positive)) != Some(&b'0')
                }
            };
            let repr = if verbatim {
                // Only ASCII bytes survive `split`.
                String::from_utf8_lossy(s).into_owned()
            } else {
                canonical_i64(result, scale, format)
            };
            return Ok(Parsed { repr, format });
        }
    }

    // Slow path (`inf.Dec`), which rejects a number without any digit: `"Ei"`, `"+Pi"`,
    // `".Ei"`, `"e-20"`. (The fast path above accepts those it can handle, e.g. `"m"`, `"Ki"`,
    // `"-"` and `"+"`, as zero.)
    if p.denom.is_empty() && p.defaulted_num {
        return Err(QuantityError::Numeric);
    }
    let max_digits = if base == 2 {
        MAX_BINARY_SIGNIFICANT_DIGITS
    } else {
        MAX_SIGNIFICANT_DIGITS
    };
    let mut d = BigDec::from_digits(p.num, p.denom, max_digits);
    if base == 10
        && narrowed == i32::MIN
        && !zero
        && (p.denom.is_empty() || precision < 0 || !d.unscaled_fits_i64(!p.positive))
    {
        return Err(QuantityError::Suffix);
    }
    if d.is_zero() {
        // Zero is not rounded, and `String()` of any zero is "0".
        return Ok(Parsed {
            repr: "0".to_owned(),
            format,
        });
    }
    if base == 10 {
        d.scale = -i64::from(saturate_i32(exponent - d.scale));
    } else {
        d.shl(u32::try_from(exponent).unwrap_or(0));
    }
    d.round_up_to(9);
    let mut format = format;
    if format == Format::BinarySI && d.cmp_u64(i64::MAX as u64) == Ordering::Greater {
        d = BigDec {
            digits: i64::MAX.to_string().bytes().map(|c| c - b'0').collect(),
            scale: 0,
        };
    }
    if format == Format::BinarySI && d.cmp_u64(1) == Ordering::Less {
        format = Format::DecimalSI;
    }
    Ok(Parsed {
        repr: canonical_dec(d, !p.positive, format),
        format,
    })
}

/// `narrowScale`.
fn saturate_i32(v: i64) -> i32 {
    i32::try_from(v).unwrap_or(if v < 0 { i32::MIN } else { i32::MAX })
}

// ---------------------------------------------------------------------------
// Numeric model (comparison, arithmetic, integer accessors).
// ---------------------------------------------------------------------------

/// Nano-units in one unit.
const NANO: i128 = 1_000_000_000;

/// Upper bound on the digits a symbolic operation may materialise; values
/// whose exact result would need more are reported as unrepresentable.
const MAX_BIG_DIGITS: i64 = 4096;

/// Exact value `(-1)^neg × digits × 10^exp`, normalised (no leading or
/// trailing zero digits; zero is `digits == []`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Num {
    neg: bool,
    digits: Vec<u8>,
    exp: i64,
}

impl Num {
    fn zero() -> Self {
        Self {
            neg: false,
            digits: Vec::new(),
            exp: 0,
        }
    }

    fn normalise(mut self) -> Self {
        let lead = self.digits.iter().take_while(|&&d| d == 0).count();
        self.digits.drain(..lead);
        while self.digits.last() == Some(&0) {
            self.digits.pop();
            self.exp += 1;
        }
        if self.digits.is_empty() {
            return Self::zero();
        }
        self
    }

    fn from_i128(v: i128, exp: i64) -> Self {
        let digits = v
            .unsigned_abs()
            .to_string()
            .bytes()
            .map(|c| c - b'0')
            .collect();
        Self {
            neg: v < 0,
            digits,
            exp,
        }
        .normalise()
    }

    /// Position of the most significant digit (`len + exp`).
    fn magnitude(&self) -> i64 {
        i64::try_from(self.digits.len())
            .unwrap_or(i64::MAX)
            .saturating_add(self.exp)
    }

    fn cmp_abs(&self, o: &Self) -> Ordering {
        match (self.digits.is_empty(), o.digits.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self
                .magnitude()
                .cmp(&o.magnitude())
                .then_with(|| self.digits.cmp(&o.digits)),
        }
    }

    fn signum(&self) -> i8 {
        match (self.digits.is_empty(), self.neg) {
            (true, _) => 0,
            (false, true) => -1,
            (false, false) => 1,
        }
    }

    fn cmp_value(&self, o: &Self) -> Ordering {
        let (a, b) = (self.signum(), o.signum());
        if a != b {
            return a.cmp(&b);
        }
        let mag = self.cmp_abs(o);
        if a < 0 { mag.reverse() } else { mag }
    }

    /// `boundScaleGap`: `self` rounded away from zero to a multiple of
    /// `10^floor`; `None` when it already is one.
    fn bounded(&self, floor: i64) -> Option<Self> {
        if self.exp >= floor {
            return None;
        }
        let mut d = BigDec {
            digits: self.digits.clone(),
            scale: -self.exp,
        };
        d.round_up_to(-floor);
        Some(Self {
            neg: self.neg,
            digits: d.digits,
            exp: -d.scale,
        })
    }

    /// `self + (-1)^negate_o × o` (`addDecBoundedScale`): when the operands'
    /// scales are more than 29 orders of magnitude apart, the finer operand is
    /// first rounded away from zero. `None` when the result has more than
    /// [`MAX_BIG_DIGITS`] significant digits.
    ///
    /// `scales` are those of the operands' texts ([`text_scale`]), as upstream
    /// has them after reading the canonical text. (An upstream value that was
    /// never written out keeps the scale of its input, `40` for `"10e40"`.)
    fn add(&self, o: &Self, negate_o: bool, scales: (i64, i64)) -> Option<Self> {
        let o_neg = o.neg != negate_o;
        if o.digits.is_empty() {
            return Some(Self {
                neg: self.neg,
                digits: self.digits.clone(),
                exp: self.exp,
            });
        }
        if self.digits.is_empty() {
            return Some(Self {
                neg: o_neg,
                digits: o.digits.clone(),
                exp: o.exp,
            });
        }
        let gap = i64::try_from(MAX_SIGNIFICANT_DIGITS).unwrap_or(0);
        let (low_self, low_o) = (
            self.bounded(scales.1.saturating_sub(gap)),
            o.bounded(scales.0.saturating_sub(gap)),
        );
        let (this, o) = (
            low_self.as_ref().unwrap_or(self),
            low_o.as_ref().unwrap_or(o),
        );
        let exp = this.exp.min(o.exp);
        let top = this.magnitude().max(o.magnitude());
        // Bounds the work: the operands' lowest digits are at most 29 columns
        // apart here.
        let span = top.checked_sub(exp)?.checked_add(1)?;
        if span > 2 * MAX_BIG_DIGITS + 2 {
            return None;
        }
        let width = usize::try_from(span).ok()?;
        // Least-significant-first aligned magnitudes.
        let aligned = |n: &Self| -> Vec<i16> {
            let mut v = vec![0i16; width];
            let shift = usize::try_from(n.exp - exp).unwrap_or(0);
            for (k, &d) in n.digits.iter().rev().enumerate() {
                if let Some(slot) = v.get_mut(shift + k) {
                    *slot = i16::from(d);
                }
            }
            v
        };
        let (a, b) = (aligned(this), aligned(o));
        let same = this.neg == o_neg;
        // Opposite signs: subtract the smaller magnitude from the larger.
        let (x, y, neg) = if same || this.cmp_abs(o) != Ordering::Less {
            (a, b, this.neg)
        } else {
            (b, a, o_neg)
        };
        let sign: i16 = if same { 1 } else { -1 };
        let mut carry = 0i16;
        let mut out = Vec::with_capacity(width);
        for (p, q) in x.iter().zip(&y) {
            let mut s = p + sign * q + carry;
            carry = 0;
            if s >= 10 {
                s -= 10;
                carry = 1;
            } else if s < 0 {
                s += 10;
                carry = -1;
            }
            out.push(u8::try_from(s).ok()?);
        }
        out.reverse();
        let n = Self {
            neg,
            digits: out,
            exp,
        }
        .normalise();
        i64::try_from(n.digits.len())
            .is_ok_and(|l| l <= MAX_BIG_DIGITS)
            .then_some(n)
    }
}

/// Exact value of a canonical `String()` (or cached input) without allocating:
/// the number of nano-units, when it fits `i128`.
fn nanos_of(repr: &[u8]) -> Option<i128> {
    let p = split(repr).ok()?;
    let (base, exponent, _) = interpret(p.suffix)?;
    let mut mant: i128 = 0;
    let mut frac: i64 = 0;
    let mut seen_dot = false;
    for &c in p.value {
        match c {
            b'0'..=b'9' => {
                mant = mant.checked_mul(10)?.checked_add(i128::from(c - b'0'))?;
                if seen_dot {
                    frac += 1;
                }
            }
            b'.' => seen_dot = true,
            _ => {}
        }
    }
    if mant == 0 {
        return Some(0);
    }
    let (e10, bin) = if base == 10 {
        (exponent.saturating_add(9 - frac), 0)
    } else {
        (9 - frac, exponent)
    };
    if bin > 0 {
        mant = mant.checked_mul(1i128.checked_shl(u32::try_from(bin).ok()?)?)?;
    }
    let mut v = if e10 >= 0 {
        mant.checked_mul(10i128.checked_pow(u32::try_from(e10).ok()?)?)?
    } else {
        let d = 10i128.checked_pow(u32::try_from(e10.unsigned_abs()).ok()?)?;
        if mant % d != 0 {
            return None;
        }
        mant / d
    };
    if !p.positive {
        v = -v;
    }
    Some(v)
}

/// The scale upstream gives the amount it parses from a canonical `String()`:
/// the power of ten its (up to 29 digit) mantissa is multiplied with.
fn text_scale(repr: &[u8]) -> i64 {
    let Ok(p) = split(repr) else {
        return 0;
    };
    let Some((base, exponent, _)) = interpret(p.suffix) else {
        return 0;
    };
    let len = |s: &[u8]| i64::try_from(s.len()).unwrap_or(i64::MAX);
    let fraction = len(p.denom);
    if base != 10 {
        return -fraction;
    }
    let zeros = p.num.iter().chain(p.denom).take_while(|&&c| c == b'0');
    let significant = len(p.num) + fraction - i64::try_from(zeros.count()).unwrap_or(i64::MAX);
    let dropped = significant - i64::try_from(MAX_SIGNIFICANT_DIGITS).unwrap_or(0);
    exponent
        .saturating_sub(fraction)
        .saturating_add(dropped.max(0))
}

/// Exact symbolic value of a canonical `String()` (or cached input).
fn num_of(repr: &[u8]) -> Num {
    let Ok(p) = split(repr) else {
        return Num::zero();
    };
    let Some((base, exponent, _)) = interpret(p.suffix) else {
        return Num::zero();
    };
    let mut d = BigDec::parse(p.value);
    let exp = if base == 10 {
        exponent.saturating_sub(d.scale)
    } else {
        d.shl(u32::try_from(exponent).unwrap_or(0));
        -d.scale
    };
    Num {
        neg: !p.positive,
        digits: d.digits,
        exp,
    }
    .normalise()
}

/// `CanonicalizeBytes` for an arbitrary exact value (arithmetic results).
fn canonical_num(n: &Num, format: Format) -> Option<String> {
    if n.digits.is_empty() {
        return Some("0".to_owned());
    }
    let format = match format {
        Format::BinarySI if n.cmp_abs(&Num::from_i128(1024, 0)) == Ordering::Less => {
            Format::DecimalSI
        }
        Format::BinarySI if n.exp >= 0 => {
            if let Some(s) = base1024_num(n) {
                return Some(s);
            }
            // A power of 1024 past `Ei` has no suffix.
            Format::DecimalExponent
        }
        // Not an integer: "don't lose precision", show as DecimalSI.
        Format::BinarySI => Format::DecimalSI,
        f => f,
    };
    // `canonical_decimal` writes exponents past `i32` out as zeros, which only
    // sums of the largest quantities need.
    if n.exp > i64::from(i32::MAX) + MAX_BIG_DIGITS {
        return None;
    }
    Some(canonical_decimal(n.neg, &n.digits, n.exp, format))
}

/// Base-1024 canonical form of a non-zero integer `Num`
/// (`removeBigIntFactors`), or `None` when its power of 1024 is past `Ei`.
fn base1024_num(n: &Num) -> Option<String> {
    // `exponentNotationBinarySIShortCircuitThreshold`.
    if n.exp >= 70 {
        return None;
    }
    let zeros = usize::try_from(n.exp).ok()?;
    let int = |digits: &[u8]| {
        let mut v: i128 = 0;
        for &d in digits {
            v = v.checked_mul(10)?.checked_add(i128::from(d))?;
        }
        Some(v)
    };
    let mut digits = n.digits.clone();
    digits.resize(digits.len() + zeros, 0);
    if let Some(v) = int(&digits) {
        return base1024(if n.neg { -v } else { v });
    }
    let mut e = 0;
    loop {
        // Long division by 1024; stop at the first non-zero remainder.
        let mut q = Vec::with_capacity(digits.len());
        let mut rem = 0u32;
        for &d in &digits {
            let x = rem * 10 + u32::from(d);
            q.push(u8::try_from(x / 1024).ok()?);
            rem = x % 1024;
        }
        if rem != 0 {
            break;
        }
        let lead = q.iter().take_while(|&&d| d == 0).count();
        q.drain(..lead);
        if q.is_empty() {
            break;
        }
        digits = q;
        e += 1;
    }
    let suffix = binary_suffix(e)?;
    let mut s = String::with_capacity(digits.len() + 3);
    if n.neg {
        s.push('-');
    }
    s.extend(digits.iter().map(|&c| char::from(b'0' + c)));
    s.push_str(suffix);
    Some(s)
}

/// Rounds `nanos / unit` away from zero (Go `ScaledValue` on the int64 path).
fn scaled_away_from_zero(nanos: i128, unit: i128) -> Option<i64> {
    let q = nanos / unit;
    let q = if nanos % unit == 0 {
        q
    } else if nanos > 0 {
        q + 1
    } else {
        q - 1
    };
    i64::try_from(q).ok()
}

/// `resource.Quantity`: a fixed-point number kept as its canonical `String()`
/// (what both Go encoders emit), which always encodes its exact value, and its
/// [`Format`].
///
/// Equality, ordering and hashing are by **numeric value** (upstream `Cmp`,
/// as used by `equality.Semantic`), so `"1"`, `"+1"` and `"1000m"` are equal;
/// compare [`Quantity::as_str`] for byte-level identity.
///
/// The default value is the zero quantity and encodes as `"0"`.
#[derive(Clone, Default)]
pub struct Quantity {
    /// `String()` (empty = `"0"`).
    repr: Box<str>,
    format: Format,
}

const _: () = assert!(core::mem::size_of::<Quantity>() <= 24);

impl Quantity {
    /// `resource.ParseQuantity(s)` (no whitespace trimming: that is `UnmarshalJSON`'s job).
    pub fn parse(s: &str) -> Result<Self, QuantityError> {
        Self::parse_bytes(s.as_bytes())
    }

    /// [`Quantity::parse`] over raw bytes (anything non-ASCII is a format error, as upstream).
    pub fn parse_bytes(s: &[u8]) -> Result<Self, QuantityError> {
        let p = parse(s)?;
        Ok(Self {
            repr: p.repr.into_boxed_str(),
            format: p.format,
        })
    }

    /// `resource.NewQuantity(value, format)`.
    #[must_use]
    pub fn new(value: i64, format: Format) -> Self {
        // Every `i64 × 10^-3` value has a canonical form.
        Self::from_num(&Num::from_i128(i128::from(value), 0), format).unwrap_or_default()
    }

    /// `resource.NewMilliQuantity(milli, format)`.
    #[must_use]
    pub fn new_milli(milli: i64, format: Format) -> Self {
        Self::from_num(&Num::from_i128(i128::from(milli), -3), format).unwrap_or_default()
    }

    fn from_num(n: &Num, format: Format) -> Option<Self> {
        Some(Self {
            repr: canonical_num(n, format)?.into_boxed_str(),
            format,
        })
    }

    /// Canonical string (`Quantity.String()`; `"0"` for the zero value).
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        if self.repr.is_empty() {
            "0"
        } else {
            &self.repr
        }
    }

    /// The stored [`Format`] (`Quantity.Format`).
    #[inline]
    #[must_use]
    pub fn format(&self) -> Format {
        self.format
    }

    /// `Quantity.IsZero()`.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        // Parsing and arithmetic canonicalize every zero to "0". as_str()
        // also maps the empty representation of the default value to "0".
        self.as_str() == "0"
    }

    /// Whether the value is a whole number, at any magnitude (the second
    /// result of `Quantity.AsScale(0)`).
    #[must_use]
    pub fn is_integer(&self) -> bool {
        self.as_nanos_i128()
            .map_or_else(|| self.num().exp >= 0, |n| n % NANO == 0)
    }

    /// `ParseQuantity` acceptance check.
    #[must_use]
    pub fn is_valid(s: &str) -> bool {
        Self::parse(s).is_ok()
    }

    /// Exact value in nano-units (`1n`), when it fits `i128` (|value| < ~1.7e29).
    #[must_use]
    pub fn as_nanos_i128(&self) -> Option<i128> {
        if self.repr.is_empty() {
            Some(0)
        } else {
            nanos_of(self.repr.as_bytes())
        }
    }

    /// `Quantity.MilliValue()`: the value in milli-units, rounded up (away from
    /// zero, like the upstream `int64` path); `None` when it does not fit `i64`.
    #[must_use]
    pub fn as_milli_i64(&self) -> Option<i64> {
        scaled_away_from_zero(self.as_nanos_i128()?, NANO / 1000)
    }

    /// `Quantity.Value()`: the value in whole units (bytes for memory and
    /// storage), rounded up (away from zero); `None` when it does not fit `i64`.
    #[must_use]
    pub fn as_bytes_i64(&self) -> Option<i64> {
        scaled_away_from_zero(self.as_nanos_i128()?, NANO)
    }

    fn num(&self) -> Num {
        num_of(self.as_str().as_bytes())
    }

    fn combine(&self, other: &Self, negate: bool) -> Option<Self> {
        // `Add` / `Sub`: a zero receiver adopts the operand's format.
        let format = if self.is_zero() {
            other.format
        } else {
            self.format
        };
        // Below 10^20 no two scales are more than 29 orders of magnitude apart,
        // so the sum is exact ([`Num::add`]).
        let small = |q: &Self| {
            q.as_nanos_i128()
                .filter(|n| n.unsigned_abs() < 10u128.pow(29))
        };
        if let (Some(a), Some(b)) = (small(self), small(other)) {
            let r = if negate {
                a.checked_sub(b)
            } else {
                a.checked_add(b)
            };
            if let Some(r) = r {
                return Self::from_num(&Num::from_i128(r, -9), format);
            }
        }
        let scales = (
            text_scale(self.as_str().as_bytes()),
            text_scale(other.as_str().as_bytes()),
        );
        Self::from_num(&self.num().add(&other.num(), negate, scales)?, format)
    }

    /// `q.Add(y)` as a new value. Operands more than 29 orders of magnitude
    /// apart are rounded as upstream, so the sum of two parsed quantities always
    /// fits. `None` only when repeated sums need more than 4096 significant
    /// digits.
    #[must_use]
    pub fn checked_add(&self, other: &Self) -> Option<Self> {
        self.combine(other, false)
    }

    /// `q.Sub(y)` as a new value, with the limits of [`Quantity::checked_add`].
    #[must_use]
    pub fn checked_sub(&self, other: &Self) -> Option<Self> {
        self.combine(other, true)
    }

    /// `Quantity.UnmarshalJSON(null)` on a non-pointer field (`q.Set(0)`): zero,
    /// in the same format.
    pub fn unmarshal_json_null(&mut self) {
        self.repr = Box::default();
    }
}

impl PartialEq for Quantity {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Quantity {}

impl PartialOrd for Quantity {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Quantity {
    /// `Quantity.Cmp`: numeric order.
    fn cmp(&self, other: &Self) -> Ordering {
        // Defaulted requests often copy their limits. Identical text always
        // represents the same quantity, even beyond the i128 nano-unit range.
        // Different spellings (e.g. 1Gi and 1073741824) still need numeric order.
        if self.as_str() == other.as_str() {
            return Ordering::Equal;
        }
        match (self.as_nanos_i128(), other.as_nanos_i128()) {
            (Some(a), Some(b)) => a.cmp(&b),
            _ => self.num().cmp_value(&other.num()),
        }
    }
}

impl Hash for Quantity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self.as_nanos_i128() {
            Some(n) => {
                0u8.hash(state);
                n.hash(state);
            }
            None => {
                1u8.hash(state);
                self.num().hash(state);
            }
        }
    }
}

impl fmt::Debug for Quantity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Quantity({:?}, {:?})", self.as_str(), self.format)
    }
}

impl fmt::Display for Quantity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Quantity {
    type Err = QuantityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for Quantity {
    type Error = QuantityError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::parse(s)
    }
}

// ---------------------------------------------------------------------------
// Wire codecs.
// ---------------------------------------------------------------------------

impl Quantity {
    /// `Quantity.MarshalJSON`: the canonical string, quoted (it is plain ASCII).
    pub fn write_json(&self, out: &mut Vec<u8>) {
        let s = self.as_str();
        out.reserve(s.len() + 2);
        out.push(b'"');
        out.extend_from_slice(s.as_bytes());
        out.push(b'"');
    }

    /// `Quantity.UnmarshalJSON(raw)`: `null` is [`Quantity::unmarshal_json_null`];
    /// otherwise strips one pair of quotes **without unescaping** (so JSON numbers
    /// are accepted too), trims Unicode white space, then `ParseQuantity`.
    pub fn read_json(&mut self, raw: &[u8]) -> Result<(), Error> {
        if raw == b"null" {
            self.unmarshal_json_null();
            return Ok(());
        }
        let inner = raw
            .strip_prefix(b"\"")
            .and_then(|r| r.strip_suffix(b"\""))
            .unwrap_or(raw);
        let Ok(s) = std::str::from_utf8(inner) else {
            return Err(Error::from(QuantityError::FormatWrong));
        };
        *self = Self::parse(s.trim())?;
        Ok(())
    }

    /// Size of the protobuf body (`string string = 1`, always present).
    #[must_use]
    pub fn proto_len(&self) -> usize {
        super::pb::bytes_len(self.as_str().len())
    }

    /// `Quantity.Marshal`: field 1 = `String()` (always written).
    pub fn write_proto(&self, out: &mut Vec<u8>) {
        super::pb::put_bytes(out, 0x0a, self.as_str().as_bytes());
    }

    /// `Quantity.Unmarshal`: each field 1 is `ParseQuantity`d verbatim (no
    /// trimming) and replaces `self`; a body without it (including an empty
    /// one) leaves `self` untouched, so a fresh value stays `"0"`.
    pub fn read_proto(&mut self, body: &[u8]) -> Result<(), Error> {
        use super::pb::{WT_LEN, expect, fields, read_len, skip_field};
        fields(body, |tag, wt, i| match tag {
            1 => {
                expect(wt, WT_LEN)?;
                *self = Self::parse_bytes(read_len(body, i)?)?;
                Ok(())
            }
            _ => skip_field(body, i, wt),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(s: &str) -> Result<String, QuantityError> {
        parse(s.as_bytes()).map(|p| p.repr)
    }

    /// `"1000E"` is `10^21`, which has no SI suffix: the text falls back to
    /// exponent notation while the format stays `DecimalSI`.
    #[test]
    fn decimal_si_beyond_exa_uses_exponent_notation() {
        for (input, want, format) in [
            ("1000E", "1e21", Format::DecimalSI),
            ("-1000E", "-1e21", Format::DecimalSI),
            ("1000000E", "1e24", Format::DecimalSI),
            ("1000000000000000000000", "1e21", Format::DecimalSI),
            ("1001E", "1001E", Format::DecimalSI),
            ("100000000000000000000", "100E", Format::DecimalSI),
            (
                "3000000000000000000000000000000E",
                "3e48",
                Format::DecimalSI,
            ),
            ("1e21", "1e21", Format::DecimalExponent),
            ("-1e21", "-1e21", Format::DecimalExponent),
            ("1e24", "1e24", Format::DecimalExponent),
        ] {
            let v = q(input);
            assert_eq!((v.as_str(), v.format()), (want, format), "{input}");
            let reparsed = q(v.as_str());
            assert_eq!(reparsed.as_str(), want, "{input}");
            assert_eq!(reparsed, v, "{input}");
        }
        let big = q("1000E");
        assert!(big > q("1") && big < q("1001E") && q("-1000E") < q("-1"));
        assert_eq!(big, q("1e21"));
        assert_eq!(big.as_bytes_i64(), None);
        assert_eq!(big.checked_add(&big).unwrap().as_str(), "2e21");
        assert_eq!(big.checked_sub(&big).unwrap().as_str(), "0");
        assert_eq!(format!("{big:?}"), "Quantity(\"1e21\", DecimalSI)");
    }

    /// `UnmarshalJSON(null)` is `q.Set(0)`: the old text goes, the format stays.
    #[test]
    fn null_zeroes_the_value_and_keeps_the_format() {
        for (input, format) in [
            ("1m", Format::DecimalSI),
            ("0", Format::DecimalSI),
            ("0.5", Format::DecimalSI),
            ("1Gi", Format::BinarySI),
        ] {
            let mut v = q(input);
            v.read_json(b"null").unwrap();
            assert_eq!((v.as_str(), v.format()), ("0", format), "{input}");
            assert!(v.is_zero(), "{input}");
            assert_eq!(v, Quantity::default(), "{input}");
        }
    }

    /// Operands whose lowest digits are more than 29 orders of magnitude apart
    /// round the finer one away from zero (`boundScaleGap`), so a sum never
    /// writes out a huge exponent. Expected texts from upstream v1.38.0.
    #[test]
    fn far_apart_operands_are_rounded_like_upstream() {
        // Upstream's results for operands read back from their canonical text.
        for (a, b, sum, difference) in [
            (
                "1e4095",
                "1",
                "1000000000000000000000000000010e4065",
                "999999999999999999999999999990e4065",
            ),
            (
                "1e1000000",
                "1n",
                "10000000000000000000000000000010e999969",
                "9999999999999999999999999999990e999969",
            ),
            (
                "-1",
                "1e4096",
                "9999999999999999999999999999990e4065",
                "-10000000000000000000000000000010e4065",
            ),
            (
                "1e29",
                "1n",
                "100000000000000000000000000000010e-3",
                "99999999999999999999999999999990e-3",
            ),
            (
                "1e30",
                "1",
                "1000000000000000000000000000010",
                "999999999999999999999999999990",
            ),
            // 29 orders of magnitude are still exact.
            (
                "1e20",
                "1n",
                "100000000000000000000000000001e-9",
                "99999999999999999999999999999e-9",
            ),
            ("1e2147483647", "1e2147483647", "20e2147483646", "0"),
            // The sum's own exponent (`2^31`) does not fit `i32`.
            (
                "9e2147483647",
                "1e2147483647",
                "100e2147483646",
                "80e2147483646",
            ),
        ] {
            let (x, y) = (q(a), q(b));
            assert_eq!(x.checked_add(&y).unwrap().as_str(), sum, "{a} + {b}");
            assert_eq!(x.checked_sub(&y).unwrap().as_str(), difference, "{a} - {b}");
        }
        // Parsing keeps 29 significant digits, so these two are equal.
        let a = q(&format!("1{}", "0".repeat(4095)));
        assert_eq!(a.checked_sub(&q(&"9".repeat(4095))).unwrap().as_str(), "0");
    }

    /// `BinarySI` arithmetic past `Ei` has no suffix left: the text is the plain
    /// number and still encodes the exact magnitude.
    #[test]
    fn binary_si_past_ei_is_written_without_a_suffix() {
        let doubled = |n: usize| {
            let mut x = q("1Ei");
            for _ in 0..n {
                x = x.checked_add(&x).unwrap();
            }
            x
        };
        for (n, want) in [
            (9, "512Ei"),
            (10, "1180591620717411303424"),
            (11, "2361183241434822606848"),
            (70, "1361129467683753853853498429727072845824"),
            (80, "1393796574908163946345982392040522594123776"),
        ] {
            let x = doubled(n);
            assert_eq!((x.as_str(), x.format()), (want, Format::BinarySI), "{n}");
        }
        let (x, y) = (doubled(10), doubled(11));
        // Parsing caps BinarySI at MaxInt64, arithmetic does not.
        assert!(x > q("1024Ei") && x.as_bytes_i64().is_none());
        let back = y.checked_sub(&x).unwrap();
        assert_eq!(back, x);
        assert_eq!(back.checked_sub(&doubled(9)).unwrap().as_str(), "512Ei");
    }

    /// Exponents outside `int32` saturate instead of wrapping, except for the
    /// inputs earlier releases rejected. Expected values from upstream v1.38.0.
    #[test]
    fn huge_exponents_match_upstream() {
        for (input, want) in [
            ("1.25e2147483648", "1.25e2147483648"),
            ("1e2147483647", "10e2147483646"),
            ("10e2147483647", "100e2147483646"),
            ("1e4294967297", "10e2147483646"),
            ("1e99999999999", "10e2147483646"),
            ("1e9223372036854775807", "10e2147483646"),
            ("1e-4294967297", "1e-9"),
            ("1.25e-2147483648", "1e-9"),
            ("0e4294967297", "0"),
        ] {
            assert_eq!(canon(input).as_deref(), Ok(want), "{input}");
        }
        for bad in ["1e2147483648", "1e-2147483648", "1e9223372036854775808"] {
            assert_eq!(canon(bad), Err(QuantityError::Suffix), "{bad}");
        }
    }

    #[test]
    fn round_up_carry_and_split_int() {
        // 0.9999999999 rounds up to 1 (all nines carry into a new digit).
        assert_eq!(canon("0.9999999999").as_deref(), Ok("1"));
        assert_eq!(canon("-9.9999999999").as_deref(), Ok("-10"));
        let d = BigDec {
            digits: vec![1],
            scale: -29,
        };
        assert_eq!(d.split_int(), Some((10u128.pow(29), false)));
    }

    fn q(s: &str) -> Quantity {
        Quantity::parse(s).unwrap()
    }

    /// Every pair below was produced by `resource.MustParse(in)` + `json.Marshal` with
    /// k8s.io/apimachinery v0.38.0 (the spike's fixture corpus re-checks them end to end).
    #[test]
    fn matches_upstream_string() {
        for (input, want) in [
            ("0.5", "500m"),
            ("1000m", "1"),
            ("2000Mi", "2000Mi"),
            ("0.000", "0"),
            ("1.5Gi", "1536Mi"),
            ("0", "0"),
            ("+1", "+1"),
            ("-0", "0"),
            ("1024Mi", "1Gi"),
            ("1032Mi", "1032Mi"),
            ("1e3", "1e3"),
            ("1E3", "1E3"),
            ("100m", "100m"),
            ("0.1m", "100u"),
            ("1n", "1n"),
            ("0.1n", "1n"),
            ("1.G", "1.G"),
            (".5", "500m"),
            ("5.", "5."),
            ("1e400", "10e399"),
            ("1e-400", "1e-9"),
            ("12e6", "12e6"),
            ("1Ki", "1Ki"),
            ("1.5", "1500m"),
            ("123456789012345678901", "123456789012345678901"),
            ("9223372036854775807Ki", "9223372036854775807"),
            ("-1.5Gi", "-1536Mi"),
            ("0.5Ki", "512"),
            ("1500Mi", "1500Mi"),
            ("1e-3", "1e-3"),
            ("1e1", "10"),
            ("1e2", "100"),
            ("010", "010"),
            ("1.000", "1"),
            ("3000000000000000000000000000000E", "3e48"),
            ("9223372036854775808", "9223372036854775808"),
            ("-9223372036854775808", "-9223372036854775808"),
            ("1234567890123456789", "1234567890123456789"),
            (
                "123456789012345678901234567890123",
                "123456789012345678901234567900k",
            ),
            ("0.0000000001", "1n"),
            ("-0.0000000001", "-1n"),
        ] {
            assert_eq!(canon(input).as_deref(), Ok(want), "{input}");
        }
    }

    #[test]
    fn rejects_like_upstream() {
        for bad in [
            "",
            " 1",
            "1 ",
            "1Kb",
            "1e",
            "1ee5",
            "abc",
            "1.2.3",
            "1e99999999999999999999",
        ] {
            assert!(canon(bad).is_err(), "{bad:?}");
        }
        assert_eq!(canon("1kM"), Err(QuantityError::Suffix));
        assert_eq!(canon("1 "), Err(QuantityError::FormatWrong));
    }

    /// A numeric part without any digit fails on upstream's `inf.Dec` slow path but the
    /// int64 fast path parses the implied `"0"`, so which inputs fail depends on the suffix.
    #[test]
    fn missing_numeric_part_matches_upstream() {
        for bad in [
            "Ei", "+Ei", "-Ei", ".Ei", "+.Ei", "Pi", "+Pi", "e-20", "E-10",
        ] {
            assert_eq!(canon(bad), Err(QuantityError::Numeric), "{bad:?}");
        }
        for zero in [
            "m", "Ki", "+Ki", "-m", ".Ki", "+", "-", ".", "-.", "Ti", "e5", "E", "n", "u", "0Ei",
        ] {
            assert_eq!(canon(zero).as_deref(), Ok("0"), "{zero:?}");
        }
    }

    #[test]
    fn stored_format() {
        assert_eq!(q("1Ki").format(), Format::BinarySI);
        assert_eq!(q("0.5Ki").format(), Format::BinarySI);
        assert_eq!(q("0.0001Ki").format(), Format::DecimalSI);
        assert_eq!(q("1e3").format(), Format::DecimalExponent);
    }

    #[test]
    fn numeric_order_and_accessors() {
        assert_eq!(q("1"), q("1000m"));
        assert_eq!(q("+1"), q("1"));
        assert!(q("1Ki") > q("1k"));
        assert!(q("-1") < q("0"));
        assert!(q("1e400") > q("9e399"));
        assert!(q("-1e400") < q("-9e399"));
        assert!(q("1e400") > q("1Ei"));
        assert_eq!(q("1500m").as_milli_i64(), Some(1500));
        assert_eq!(q("1.5").as_bytes_i64(), Some(2));
        assert_eq!(q("-1.5").as_bytes_i64(), Some(-2));
        assert_eq!(q("1n").as_milli_i64(), Some(1));
        assert_eq!(q("1Gi").as_bytes_i64(), Some(1 << 30));
        assert_eq!(q("1e400").as_bytes_i64(), None);
        assert_eq!(q("9223372036854775807").as_bytes_i64(), Some(i64::MAX));
        assert_eq!(q("9223372036854775808").as_bytes_i64(), None);
        assert!(q("0").is_zero() && Quantity::default().is_zero() && q("0Mi").is_zero());
        assert!(!q("1n").is_zero());
    }

    #[test]
    fn arithmetic_matches_upstream_formatting() {
        let add = |a: &str, b: &str| q(a).checked_add(&q(b)).unwrap().as_str().to_owned();
        let sub = |a: &str, b: &str| q(a).checked_sub(&q(b)).unwrap().as_str().to_owned();
        assert_eq!(add("1Ki", "1Ki"), "2Ki");
        assert_eq!(add("512", "512"), "1024");
        assert_eq!(add("0.5Ki", "0.5Ki"), "1Ki");
        assert_eq!(add("100m", "900m"), "1");
        assert_eq!(add("0", "1Ki"), "1Ki");
        assert_eq!(add("1Gi", "500m"), "1073741824500m");
        assert_eq!(sub("1", "1500m"), "-500m");
        assert_eq!(sub("1Gi", "1Gi"), "0");
        assert_eq!(add("1e3", "1"), "1001");
        assert_eq!(add("1e400", "1e400"), "20e399");
        assert_eq!(sub("1e400", "1e400"), "0");
        assert_eq!(Quantity::new(1536, Format::BinarySI).as_str(), "1536");
        assert_eq!(Quantity::new(2048, Format::BinarySI).as_str(), "2Ki");
        assert_eq!(
            Quantity::new_milli(1500, Format::DecimalSI).as_str(),
            "1500m"
        );
        assert_eq!(Quantity::new(0, Format::DecimalSI).as_str(), "0");
    }

    #[test]
    fn json_and_proto() {
        let mut v = Quantity::default();
        v.read_json(br#"" 1.5Gi ""#).unwrap();
        assert_eq!(v.as_str(), "1536Mi");
        v.read_json(b"5").unwrap();
        assert_eq!(v.as_str(), "5");
        v.read_json(b"null").unwrap();
        assert_eq!(v.as_str(), "0");
        let mut out = Vec::new();
        v.write_json(&mut out);
        assert_eq!(out, br#""0""#);
        assert!(v.read_json(br#""1Kb""#).is_err());
        let mut pb = Vec::new();
        q("100m").write_proto(&mut pb);
        assert_eq!(pb, b"\x0a\x04100m");
        assert_eq!(pb.len(), q("100m").proto_len());
        let mut back = Quantity::default();
        back.read_proto(&pb).unwrap();
        assert_eq!(back.as_str(), "100m");
        let mut z = Quantity::default();
        z.read_proto(&[]).unwrap();
        assert_eq!(z.as_str(), "0");
        assert!(z.read_proto(b"\x0a\x02 1").is_err());
    }
}
