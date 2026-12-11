//! `resource.Quantity` parsing, canonical formatting, comparison and
//! arithmetic, ported from `k8s.io/apimachinery/pkg/api/resource`
//! (`ParseQuantity`, `CanonicalizeBytes`, `String`, `Cmp`, `Add`, `Sub`,
//! `Value`, `MilliValue`).
//!
//! The parser and formatter are the `rk-apigen-spike` port verified against
//! 1,254/1,254 Go fixtures. Upstream keeps a parsed amount (`int64Amount`
//! fast path or `inf.Dec` slow path) plus an optional cached string `s`.
//! `ParseQuantity` caches the *input* verbatim when it is already in
//! "canonical form" by its own (quirky) test, so `"+1"`, `"010"` and `"1.G"`
//! round-trip unchanged while `"0.5"` becomes `"500m"` and `"1024Mi"` becomes
//! `"1Gi"`. Both wire encoders emit `String()`.
//!
//! The display text and the numeric value are tracked **separately**, because
//! upstream's `String()` does not always describe its amount:
//!
//! * a `DecimalSI` exponent without an SI suffix (`>= 21`) is silently dropped
//!   by `CanonicalizeBytes`, so `"1000E"` (`10^21`) displays as `"1"` yet
//!   compares `>` `"1"`;
//! * likewise a `BinarySI` power of 1024 beyond `Ei` has no suffix, so the
//!   arithmetic result `1024Ei` (`2^70`, e.g. `1Ei` doubled ten times)
//!   displays as `"1"` yet compares `>` `"1Ei"`;
//! * JSON `null` decoded into an existing value zeroes the amount but keeps a
//!   cached display string (`"1m"` then `null` displays `"1m"` and is zero).
//!
//! Every quantity is an exact multiple of `1n` (parsing rounds up to nano), so
//! comparisons and the integer accessors run on an allocation-free `i128`
//! count of nano-units for every value below ~1.7e29; only astronomically large
//! values fall back to a symbolic big decimal (`digits × 10^exp`), which also
//! keeps `"1e400"` at O(input) instead of upstream's `big.Int` exponentiation.
//!
//! [`Quantity::as_milli_i64`] / [`Quantity::as_bytes_i64`] round away from
//! zero and return `None` when the result does not fit `i64`. Upstream's
//! `MilliValue()` / `Value()` agree on the `int64Amount` path, but on the
//! `inf.Dec` slow path (`scaledValue`) they compute *truncate-toward-zero
//! plus one* for any inexact result, which is wrong for negatives: `"-1.1n"`
//! (rounded to `-2n`) gives `Value() == 1` upstream and `Some(-1)` here.
//! The differential replay counts every such case.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use super::error::Error;

/// `ParseQuantity` failure (upstream error variables).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuantityError {
    /// `ErrFormatWrong`: does not match `^([+-]?[0-9.]+)([eEinumkKMGTP]*[-+]?[0-9]*)$`.
    FormatWrong,
    /// `ErrNumeric`: numeric part unusable. Also returned (as a documented divergence) for
    /// slow-path exponents beyond ±2^30, where upstream wraps `int32` scales and tries to
    /// materialise a gigabyte-sized `big.Int`.
    Numeric,
    /// `ErrSuffix`: unknown suffix.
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

/// Result of [`parse`]: the `String()` output, the stored format, whether
/// the output is the cached input, and the decimal exponent `String()`
/// silently dropped (non-zero only for `DecimalSI` exponents without a suffix).
struct Parsed {
    repr: String,
    format: Format,
    cached: bool,
    lost: i64,
}

struct Parts<'a> {
    positive: bool,
    value: &'a [u8],
    num: &'a [u8],
    denom: &'a [u8],
    suffix: &'a [u8],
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
    loop {
        match s.get(pos) {
            None => {
                return Ok(Parts {
                    positive,
                    value: b"0",
                    num: b"0",
                    denom: b"",
                    suffix: b"",
                });
            }
            Some(b'0') => pos += 1,
            Some(_) => break,
        }
    }
    // Numerator.
    let i = digits_end(s, pos);
    if i >= end {
        return Ok(Parts {
            positive,
            value: s,
            num: sub(s, pos, end),
            denom: b"",
            suffix: b"",
        });
    }
    let num: &[u8] = if i == pos { b"0" } else { sub(s, pos, i) };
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
fn interpret(suffix: &[u8]) -> Option<(u32, i32, Format)> {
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
        // Upstream `quantitySuffixer.interpret` parses `int64` and keeps its low 32 bits as `int32`.
        [b'e' | b'E', rest @ ..] if !rest.is_empty() => {
            let [b0, b1, b2, b3, ..] = go_parse_i64(rest)?.to_le_bytes();
            (10, i32::from_le_bytes([b0, b1, b2, b3]), DecimalExponent)
        }
        _ => return None,
    })
}

/// `quantitySuffixer.constructBytes` for base 10; returns the exponent that
/// had no suffix and was therefore silently dropped from the text (0 if none).
fn push_decimal_suffix(out: &mut String, exponent: i32, format: Format) -> i64 {
    match format {
        Format::DecimalExponent => {
            if exponent != 0 {
                out.push('e');
                out.push_str(&exponent.to_string());
            }
            0
        }
        _ => {
            let suffix = match exponent {
                -9 => "n",
                -6 => "u",
                -3 => "m",
                0 => "",
                3 => "k",
                6 => "M",
                9 => "G",
                12 => "T",
                15 => "P",
                18 => "E",
                // An exponent with no DecimalSI suffix silently gets none.
                _ => return i64::from(exponent),
            };
            out.push_str(suffix);
            0
        }
    }
}

/// `binSuffixes.constructBytes(2, exponent*10)`; anything outside `Ki..Ei` has no suffix.
fn binary_suffix(e: i32) -> &'static str {
    match e {
        1 => "Ki",
        2 => "Mi",
        3 => "Gi",
        4 => "Ti",
        5 => "Pi",
        6 => "Ei",
        _ => "",
    }
}

/// Base-1024 canonical form of a non-zero integer (`AsCanonicalBase1024Bytes`)
/// and whether the text dropped a power of 1024 beyond `Ei` (so no longer
/// describes `v`).
fn base1024(v: i128) -> (String, bool) {
    let mut a = v.unsigned_abs();
    let mut e = 0;
    while a >= 1024 && a.is_multiple_of(1024) {
        a /= 1024;
        e += 1;
    }
    let mut s = String::new();
    if v < 0 {
        s.push('-');
    }
    s.push_str(&a.to_string());
    s.push_str(binary_suffix(e));
    (s, e > 6)
}

/// `CanonicalizeBytes` for the `int64Amount` fast path (text, dropped exponent).
fn canonical_i64(value: i64, scale: i32, format: Format) -> (String, i64) {
    if value == 0 {
        return ("0".to_owned(), 0);
    }
    let mut format = format;
    if format == Format::BinarySI {
        // The fast path only produces BinarySI with scale 0.
        let v = i128::from(value);
        if scale == 0 && !(-1024 < v && v < 1024) {
            // |v| < 2^63, so the power of 1024 is at most `Ei`: never dropped.
            return (base1024(v).0, 0);
        }
        format = Format::DecimalSI;
    }
    // `int64Amount.AsCanonicalBytes` (int32 exponent arithmetic wraps exactly like Go's).
    let mut amount = u128::from(value.unsigned_abs());
    let mut times = 0i32;
    while amount >= 10 && amount % 10 == 0 {
        amount /= 10;
        times += 1;
    }
    let mut exponent = scale.wrapping_add(times);
    match exponent % 3 {
        1 | -2 => {
            amount *= 10;
            exponent = exponent.wrapping_sub(1);
        }
        2 | -1 => {
            amount *= 100;
            exponent = exponent.wrapping_sub(2);
        }
        _ => {}
    }
    let mut s = String::new();
    if value < 0 {
        s.push('-');
    }
    s.push_str(&amount.to_string());
    let lost = push_decimal_suffix(&mut s, exponent, format);
    (s, lost)
}

/// Magnitude `digits × 10^-scale` (`digits` most significant first, no leading zeros;
/// empty means zero).
struct BigDec {
    digits: Vec<u8>,
    scale: i64,
}

/// Bound on slow-path scales (see [`QuantityError::Numeric`]).
const MAX_SLOW_SCALE: i64 = 1 << 30;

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

    fn is_zero(&self) -> bool {
        self.digits.is_empty()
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

    /// `Round(x, 9, inf.RoundUp)` on a non-negative non-zero value.
    fn round_up_nano(&mut self) {
        if self.scale <= 9 {
            return;
        }
        let drop = self.scale - 9;
        self.scale = 9;
        let keep = usize::try_from(drop)
            .ok()
            .and_then(|d| self.digits.len().checked_sub(d))
            .unwrap_or(0);
        if keep == 0 {
            // Every digit is below 1n: RoundUp makes it exactly 1n.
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
        let int_len = len.checked_sub(self.scale)?;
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
/// nano): text and dropped exponent.
fn canonical_dec(
    mut d: BigDec,
    negative: bool,
    format: Format,
) -> Result<(String, i64), QuantityError> {
    let mut format = format;
    if format == Format::BinarySI {
        if d.cmp_u64(1024) == Ordering::Less {
            format = Format::DecimalSI;
        } else {
            match d.split_int() {
                // Capped at MaxInt64, so the integer always fits.
                Some((int, false)) => {
                    let Ok(v) = i128::try_from(int) else {
                        return Err(QuantityError::Numeric);
                    };
                    // At most MaxInt64 < 2^63: the suffix is at most `Ei`.
                    return Ok((base1024(if negative { -v } else { v }).0, 0));
                }
                // Not an integer: "don't lose precision", show as DecimalSI.
                _ => format = Format::DecimalSI,
            }
        }
    }
    // `infDecAmount.AsCanonicalBytes`: move factors of ten into the exponent, then make the
    // exponent a multiple of three.
    let mut exponent = -d.scale;
    while d.digits.len() > 1 && d.digits.last() == Some(&0) {
        d.digits.pop();
        exponent += 1;
    }
    while exponent % 3 != 0 {
        d.digits.push(0);
        exponent -= 1;
    }
    let Ok(exponent) = i32::try_from(exponent) else {
        return Err(QuantityError::Numeric);
    };
    let mut s = String::with_capacity(d.digits.len() + 8);
    if negative {
        s.push('-');
    }
    s.extend(d.digits.iter().map(|&c| char::from(b'0' + c)));
    let lost = push_decimal_suffix(&mut s, exponent, format);
    Ok((s, lost))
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
            cached: true,
            lost: 0,
        });
    }
    let p = split(s)?;
    let (base, exponent, format) = interpret(p.suffix).ok_or(QuantityError::Suffix)?;

    let (precision, mut scale, mantissa): (i64, i32, i64) = match format {
        Format::DecimalExponent | Format::DecimalSI => (
            i64::try_from(p.num.len() + p.denom.len()).map_or(-1, |n| 18 - n),
            exponent,
            1,
        ),
        // Only non-negative binary exponents without a fraction take the fast path; the
        // precision is `15 - len(num) - int32(float32(exponent)*3/10) - 1` (exponents 10..60).
        Format::BinarySI if exponent >= 0 && p.denom.is_empty() => (
            i64::try_from(p.num.len()).map_or(-1, |n| 15 - n - (i64::from(exponent) * 3 / 10) - 1),
            0,
            1i64 << exponent,
        ),
        Format::BinarySI => (-1, 0, 1),
    };

    if let (true, Ok(denom_len)) = (precision >= 0, i32::try_from(p.denom.len())) {
        scale = scale.wrapping_sub(denom_len);
        if scale >= -9 {
            let mut shifted = Vec::with_capacity(p.num.len() + p.denom.len());
            shifted.extend_from_slice(p.num);
            shifted.extend_from_slice(p.denom);
            let value = go_parse_i64(&shifted).ok_or(QuantityError::Numeric)?;
            if let Some(result) = value.checked_mul(mantissa) {
                let result = if p.positive { result } else { -result };
                let cached = match format {
                    Format::BinarySI => exponent % 10 == 0 && value & 0x07 != 0,
                    _ => {
                        scale % 3 == 0
                            && !shifted.ends_with(b"000")
                            && shifted.first() != Some(&b'0')
                    }
                };
                let (repr, lost) = if cached {
                    // Only ASCII bytes survive `split`.
                    (String::from_utf8_lossy(s).into_owned(), 0)
                } else {
                    canonical_i64(result, scale, format)
                };
                return Ok(Parsed {
                    repr,
                    format,
                    cached,
                    lost,
                });
            }
        }
    }

    // Slow path (`inf.Dec`). `inf.Dec.SetString(value)` fails ("no digits read") when the
    // numeric part has no digit at all: `"Ei"`, `"+Pi"`, `".Ei"`, `"e-20"`. (The fast path
    // above already accepted digit-less inputs it can handle, e.g. `"m"`, `"Ki"`, `"-"` and
    // `"+"`, as zero: `strconv.ParseInt("0")` succeeds there, exactly like upstream.)
    if !p.value.iter().any(u8::is_ascii_digit) {
        return Err(QuantityError::Numeric);
    }
    let mut d = BigDec::parse(p.value);
    if d.is_zero() {
        // Upstream skips rounding for zero, and `String()` of any zero is "0".
        return Ok(Parsed {
            repr: "0".to_owned(),
            format,
            cached: false,
            lost: 0,
        });
    }
    if base == 10 {
        d.scale -= i64::from(exponent);
        if !(-MAX_SLOW_SCALE..=MAX_SLOW_SCALE).contains(&d.scale) {
            return Err(QuantityError::Numeric);
        }
    } else {
        d.shl(exponent.unsigned_abs());
    }
    d.round_up_nano();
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
    let (repr, lost) = canonical_dec(d, !p.positive, format)?;
    Ok(Parsed {
        repr,
        format,
        cached: false,
        lost,
    })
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

    /// Exact number of nano-units, when it is an integer that fits `i128`.
    fn to_nanos(&self) -> Option<i128> {
        if self.digits.is_empty() {
            return Some(0);
        }
        if self.magnitude() > 30 {
            return None;
        }
        let mut v: i128 = 0;
        for &d in &self.digits {
            v = v.checked_mul(10)?.checked_add(i128::from(d))?;
        }
        let e = self.exp + 9;
        if e >= 0 {
            v = v.checked_mul(10i128.checked_pow(u32::try_from(e).ok()?)?)?;
        } else {
            let p = 10i128.checked_pow(u32::try_from(-e).ok()?)?;
            if v % p != 0 {
                return None;
            }
            v /= p;
        }
        Some(if self.neg { -v } else { v })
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

    /// `self + (-1)^negate_o × o`, or `None` when the exact result has more
    /// than [`MAX_BIG_DIGITS`] significant digits.
    fn add(&self, o: &Self, negate_o: bool) -> Option<Self> {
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
        let exp = self.exp.min(o.exp);
        let top = self.magnitude().max(o.magnitude());
        // The limit is on the *result*, checked after normalisation below:
        // `1e4096 - 1` spans 4 098 columns (with the carry column) yet has
        // exactly 4 096 significant digits (all nines), and leading or
        // trailing cancellation can shrink a result further. This cap only
        // bounds the work: when both operands have at most MAX_BIG_DIGITS
        // digits and the columns exceed 2 × MAX_BIG_DIGITS + 2, their digit
        // ranges are disjoint, so the exact result spans at least
        // `width - 3 > MAX_BIG_DIGITS` significant digits and is rejected
        // anyway.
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
        let (a, b) = (aligned(self), aligned(o));
        let same = self.neg == o_neg;
        // Opposite signs: subtract the smaller magnitude from the larger.
        let (x, y, neg) = if same || self.cmp_abs(o) != Ordering::Less {
            (a, b, self.neg)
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
        (i64::from(exponent) + 9 - frac, 0)
    } else {
        (9 - frac, exponent)
    };
    if bin > 0 {
        mant = mant.checked_mul(1i128.checked_shl(bin.unsigned_abs())?)?;
    }
    let mut v = if e10 >= 0 {
        mant.checked_mul(10i128.checked_pow(u32::try_from(e10).ok()?)?)?
    } else {
        let d = 10i128.checked_pow(u32::try_from(-e10).ok()?)?;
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
        i64::from(exponent) - d.scale
    } else {
        d.shl(exponent.unsigned_abs());
        -d.scale
    };
    Num {
        neg: !p.positive,
        digits: d.digits,
        exp,
    }
    .normalise()
}

/// `CanonicalizeBytes` for an arbitrary exact value (arithmetic results):
/// the text and whether it dropped part of the value (a `DecimalSI` exponent
/// or a `BinarySI` power of 1024 without a suffix), so the caller must keep
/// `n` alongside it.
fn canonical_num(n: &Num, format: Format) -> Option<(String, bool)> {
    if n.digits.is_empty() {
        return Some(("0".to_owned(), false));
    }
    let mut format = format;
    if format == Format::BinarySI {
        if n.cmp_abs(&Num::from_i128(1024, 0)) == Ordering::Less {
            format = Format::DecimalSI;
        } else if n.exp >= 0 {
            // Exact integer: `AsCanonicalBase1024Bytes` on it.
            return base1024_num(n);
        } else {
            // Not an integer: "don't lose precision", show as DecimalSI.
            format = Format::DecimalSI;
        }
    }
    let mut digits = n.digits.clone();
    let mut exponent = n.exp;
    while exponent % 3 != 0 {
        digits.push(0);
        exponent -= 1;
    }
    let exponent = i32::try_from(exponent).ok()?;
    let mut s = String::with_capacity(digits.len() + 8);
    if n.neg {
        s.push('-');
    }
    s.extend(digits.iter().map(|&c| char::from(b'0' + c)));
    let lost = push_decimal_suffix(&mut s, exponent, format);
    Some((s, lost != 0))
}

/// Base-1024 canonical form of a non-zero integer `Num` (`removeBigIntFactors`)
/// and whether a power of 1024 beyond `Ei` was dropped from the text.
fn base1024_num(n: &Num) -> Option<(String, bool)> {
    if n.magnitude() <= 38 {
        let mut v: i128 = 0;
        for &d in &n.digits {
            v = v.checked_mul(10)?.checked_add(i128::from(d))?;
        }
        v = v.checked_mul(10i128.checked_pow(u32::try_from(n.exp).ok()?)?)?;
        return Some(base1024(if n.neg { -v } else { v }));
    }
    if n.magnitude() > MAX_BIG_DIGITS {
        return None;
    }
    let mut digits = n.digits.clone();
    digits.resize(digits.len() + usize::try_from(n.exp).ok()?, 0);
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
    let mut s = String::with_capacity(digits.len() + 3);
    if n.neg {
        s.push('-');
    }
    s.extend(digits.iter().map(|&c| char::from(b'0' + c)));
    s.push_str(binary_suffix(e));
    Some((s, e > 6))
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
/// (what both Go encoders emit), its [`Format`], whether that string is the
/// verbatim input upstream cached during `ParseQuantity`, and — only when the
/// text does not describe it — the exact numeric value (see the module docs:
/// `"1000E"` displays as `"1"`, `null` over a cached `"1m"` keeps `"1m"` but
/// is zero).
///
/// Equality, ordering and hashing are by **numeric value** (upstream `Cmp`,
/// as used by `equality.Semantic`), so `"1"`, `"+1"` and `"1000m"` are equal
/// while `"1000E"` is greater than `"1"`; compare [`Quantity::as_str`] for
/// byte-level identity.
///
/// The default value is the zero quantity and encodes as `"0"`.
#[derive(Clone, Default)]
pub struct Quantity {
    /// `String()` (empty = `"0"`).
    repr: Box<str>,
    /// The exact value when `repr` does not encode it (rare, boxed).
    exact: Option<Box<Num>>,
    format: Format,
    cached: bool,
}

const _: () = assert!(core::mem::size_of::<Quantity>() <= 32);

impl Quantity {
    /// `resource.ParseQuantity(s)` (no whitespace trimming: that is `UnmarshalJSON`'s job).
    pub fn parse(s: &str) -> Result<Self, QuantityError> {
        Self::parse_bytes(s.as_bytes())
    }

    /// [`Quantity::parse`] over raw bytes (anything non-ASCII is a format error, as upstream).
    pub fn parse_bytes(s: &[u8]) -> Result<Self, QuantityError> {
        let p = parse(s)?;
        let exact = (p.lost != 0).then(|| {
            let mut n = num_of(p.repr.as_bytes());
            n.exp += p.lost;
            Box::new(n)
        });
        Ok(Self {
            repr: p.repr.into_boxed_str(),
            exact,
            format: p.format,
            cached: p.cached,
        })
    }

    /// `resource.NewQuantity(value, format)`.
    #[must_use]
    pub fn new(value: i64, format: Format) -> Self {
        // Every `i64 × 10^-3` value has a canonical form.
        Self::from_num(Num::from_i128(i128::from(value), 0), format).unwrap_or_default()
    }

    /// `resource.NewMilliQuantity(milli, format)`.
    #[must_use]
    pub fn new_milli(milli: i64, format: Format) -> Self {
        Self::from_num(Num::from_i128(i128::from(milli), -3), format).unwrap_or_default()
    }

    fn from_num(n: Num, format: Format) -> Option<Self> {
        let (repr, lossy) = canonical_num(&n, format)?;
        Some(Self {
            repr: repr.into_boxed_str(),
            // The display text dropped part of the value: keep it exactly.
            exact: lossy.then(|| Box::new(n)),
            format,
            cached: false,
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

    /// `Quantity.IsZero()` (of the numeric value, not the display text).
    #[must_use]
    pub fn is_zero(&self) -> bool {
        match &self.exact {
            Some(n) => n.digits.is_empty(),
            None => self.repr.is_empty() || nanos_of(self.repr.as_bytes()) == Some(0),
        }
    }

    /// `ParseQuantity` acceptance check.
    #[must_use]
    pub fn is_valid(s: &str) -> bool {
        Self::parse(s).is_ok()
    }

    /// Exact value in nano-units (`1n`), when it fits `i128` (|value| < ~1.7e29).
    #[must_use]
    pub fn as_nanos_i128(&self) -> Option<i128> {
        match &self.exact {
            Some(n) => n.to_nanos(),
            None if self.repr.is_empty() => Some(0),
            None => nanos_of(self.repr.as_bytes()),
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
        match &self.exact {
            Some(n) => Num::clone(n),
            None => num_of(self.as_str().as_bytes()),
        }
    }

    fn combine(&self, other: &Self, negate: bool) -> Option<Self> {
        // `Add` / `Sub`: a zero receiver adopts the operand's format.
        let format = if self.is_zero() {
            other.format
        } else {
            self.format
        };
        if let (Some(a), Some(b)) = (self.as_nanos_i128(), other.as_nanos_i128()) {
            let r = if negate {
                a.checked_sub(b)
            } else {
                a.checked_add(b)
            };
            if let Some(r) = r {
                return Self::from_num(Num::from_i128(r, -9), format);
            }
        }
        Self::from_num(self.num().add(&other.num(), negate)?, format)
    }

    /// `q.Add(y)` as a new value; `None` when the exact sum would need more
    /// than 4096 significant digits (upstream would allocate without bound).
    #[must_use]
    pub fn checked_add(&self, other: &Self) -> Option<Self> {
        self.combine(other, false)
    }

    /// `q.Sub(y)` as a new value; `None` when the exact difference would need
    /// more than 4096 significant digits.
    #[must_use]
    pub fn checked_sub(&self, other: &Self) -> Option<Self> {
        self.combine(other, true)
    }

    /// `Quantity.UnmarshalJSON(null)` on a non-pointer field: upstream zeroes the
    /// amount but keeps the cached string `s` and the format. So a previously
    /// parsed canonical input keeps its text while becoming numerically zero
    /// (`"1m"` then `null`: `as_str() == "1m"`, `is_zero()`, `as_milli_i64() ==
    /// Some(0)`), and a re-canonicalised one (`"0.5"` then `null`, no cached
    /// string) becomes `"0"`.
    pub fn unmarshal_json_null(&mut self) {
        if self.cached {
            if !self.is_zero() {
                self.exact = Some(Box::new(Num::zero()));
            }
        } else {
            *self = Self {
                format: self.format,
                ..Self::default()
            };
        }
    }

    /// Whether [`Quantity::as_str`] is the verbatim input upstream cached.
    #[must_use]
    pub fn is_cached_input(&self) -> bool {
        self.cached
    }

    /// Whether [`Quantity::as_str`] accurately encodes the numeric value (i.e.
    /// `Quantity::parse(self.as_str()) == Ok(self.clone())`).
    ///
    /// Upstream `k8s.io/apimachinery` v0.37.3 `CanonicalizeBytes` silently drops
    /// `DecimalSI` exponents `>= 21` (past `E`, so `"1000E"` displays as `"1"`
    /// while remaining `10^21`) and `BinarySI` powers of `1024` past `Ei`
    /// (`>= 2^70`), and JSON `null` over a cached non-zero input keeps the
    /// cached text while zeroing the amount. In those cases this returns
    /// `false` while [`Quantity`] still preserves the exact numeric value.
    #[must_use]
    pub fn display_is_exact(&self) -> bool {
        self.exact.is_none()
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
        match &self.exact {
            None => write!(f, "Quantity({:?}, {:?})", self.as_str(), self.format),
            Some(n) => {
                write!(f, "Quantity({:?}, {:?}, exact=", self.as_str(), self.format)?;
                if n.digits.is_empty() {
                    f.write_str("0")?;
                } else {
                    if n.neg {
                        f.write_str("-")?;
                    }
                    for &d in &n.digits {
                        write!(f, "{}", char::from(b'0' + d))?;
                    }
                    if n.exp != 0 {
                        write!(f, "e{}", n.exp)?;
                    }
                }
                f.write_str(")")
            }
        }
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

    /// `"1000E"` is `10^21`: upstream prints `"1"` (no SI suffix for 21) but
    /// compares by amount.
    #[test]
    fn magnitude_is_independent_of_display() {
        let big = q("1000E");
        assert_eq!(big.as_str(), "1");
        assert!(!big.display_is_exact());
        assert!(big > q("1"));
        assert_ne!(big, q("1"));
        assert_eq!(big, q("1e21"));
        assert_eq!(big.as_bytes_i64(), None);
        assert_eq!(q("100000000000000000000").as_str(), "100E");
        let huge = q("3000000000000000000000000000000E");
        assert_eq!(huge.as_str(), "3");
        assert!(!huge.display_is_exact());
        assert!(huge > q("1e48") && huge < q("4e48"));
        let sum = big.checked_add(&big).unwrap();
        assert_eq!(sum.as_str(), "2");
        assert!(!sum.display_is_exact());
        assert_eq!(sum, q("2e21"));
        let diff = big.checked_sub(&big).unwrap();
        assert_eq!(diff.as_str(), "0");
        assert!(diff.display_is_exact());
    }

    /// Regression coverage for `DecimalSI` magnitudes past `E` (`>= 10^21`) vs
    /// `DecimalExponent` inputs matching upstream Go `k8s.io/apimachinery` v0.37.3.
    #[test]
    fn decimal_si_beyond_exa_and_exponent_regressions() {
        for (input, want_str, want_fmt, want_exact) in [
            ("1000E", "1", Format::DecimalSI, false),
            ("-1000E", "-1", Format::DecimalSI, false),
            ("1000000E", "1", Format::DecimalSI, false),
            ("1000000000000000000000", "1", Format::DecimalSI, false),
            ("1001E", "1001E", Format::DecimalSI, true),
            ("1e21", "1e21", Format::DecimalExponent, true),
            ("-1e21", "-1e21", Format::DecimalExponent, true),
            ("1e24", "1e24", Format::DecimalExponent, true),
        ] {
            let v = q(input);
            assert_eq!(v.as_str(), want_str, "{input}");
            assert_eq!(v.format(), want_fmt, "{input}");
            assert_eq!(v.display_is_exact(), want_exact, "{input}");
            let reparsed = Quantity::parse(v.as_str()).unwrap();
            assert_eq!(reparsed.as_str(), v.as_str(), "{input}");
            if want_exact {
                assert_eq!(reparsed, v, "{input}");
            } else {
                assert_ne!(reparsed, v, "{input}");
            }
        }
        assert_eq!(q("1000E"), q("1e21"));
        assert_eq!(q("-1000E"), q("-1e21"));
        assert_eq!(q("1000000E"), q("1e24"));
        assert_eq!(q("1000000000000000000000"), q("1e21"));
        assert!(q("1000000E") > q("1000E"));
        assert!(q("1001E") > q("1000E"));
        assert!(q("-1000E") < q("-1"));
        assert_eq!(
            format!("{:?}", q("1000E")),
            "Quantity(\"1\", DecimalSI, exact=1e21)"
        );
        assert_eq!(
            format!("{:?}", q("1e21")),
            "Quantity(\"1e21\", DecimalExponent)"
        );
    }

    #[test]
    fn null_over_cached_input_keeps_text_and_zeroes_value() {
        let mut v = q("1m");
        v.read_json(b"null").unwrap();
        assert_eq!(v.as_str(), "1m");
        assert!(v.is_zero());
        assert!(!v.display_is_exact());
        assert_eq!(v.as_milli_i64(), Some(0));
        assert_eq!(v, Quantity::default());
        let mut out = Vec::new();
        v.write_json(&mut out);
        assert_eq!(out, br#""1m""#);
        let mut z = q("0");
        z.read_json(b"null").unwrap();
        assert_eq!(
            (z.as_str(), z.is_zero(), z.display_is_exact()),
            ("0", true, true)
        );
        let mut w = q("0.5");
        w.read_json(b"null").unwrap();
        assert_eq!(
            (w.as_str(), w.is_zero(), w.display_is_exact()),
            ("0", true, true)
        );
    }

    #[test]
    fn four_thousand_ninety_six_digit_results_are_allowed() {
        let a = q("1e4095");
        let s = a.checked_add(&q("1")).unwrap();
        assert_eq!(s.as_str().len(), 4096);
        assert!(s.as_str().starts_with("1000") && s.as_str().ends_with("0001"));
        let d = a.checked_sub(&q("1")).unwrap();
        assert_eq!(d.as_str(), "9".repeat(4095));
        assert!(q("1e4096").checked_add(&q("1")).is_none());
    }

    /// The digit limit applies to the exact result, not to the operands'
    /// column span: `1e4096 - 1` is 4 096 nines and must succeed, while
    /// `1e4096 + 1` (4 097 digits) is rejected.
    #[test]
    fn digit_limit_is_checked_after_subtraction() {
        let big = q("1e4096");
        let d = big
            .checked_sub(&q("1"))
            .expect("1e4096 - 1 has 4096 digits");
        assert_eq!(d.as_str(), "9".repeat(4096));
        assert!(d < big && d > q("1e4095"));
        assert_eq!(d.checked_add(&q("1")).unwrap(), big);
        // Same magnitude via `-1 + 1e4096` and a negated difference.
        assert_eq!(q("-1").checked_add(&big).unwrap(), d);
        assert_eq!(
            q("1").checked_sub(&big).unwrap().as_str(),
            format!("-{}", "9".repeat(4096))
        );
        assert!(big.checked_add(&q("1")).is_none());
        assert!(q("-1e4096").checked_sub(&q("1")).is_none());
        // Massive cancellation of long operands is fine; disjoint far-apart
        // operands are still rejected without materialising the columns.
        let a = q(&format!("1{}", "0".repeat(4095)));
        assert_eq!(a.checked_sub(&q(&"9".repeat(4095))).unwrap().as_str(), "1");
        assert!(q("1e1000000").checked_sub(&q("1")).is_none());
    }

    /// `BinarySI` arithmetic past `Ei` drops the suffix from the text (as
    /// upstream) but must keep the exact magnitude: `1Ei` doubled ten times is
    /// `2^70`, displayed as `"1"`.
    #[test]
    fn binary_si_overflowing_ei_keeps_its_magnitude() {
        let ei = q("1Ei");
        let mut x = ei.clone();
        for _ in 0..10 {
            x = x.checked_add(&x).unwrap();
        }
        assert_eq!(x.format(), Format::BinarySI);
        assert_eq!(x.as_str(), "1");
        assert!(x > ei);
        assert!(x > q("1"));
        assert_ne!(x, q("1"));
        assert_eq!(x, q("1180591620717411303424"));
        // Parsing caps BinarySI at MaxInt64, arithmetic does not.
        assert!(x > q("1024Ei"));
        assert_eq!(x.as_bytes_i64(), None);
        // One more doubling keeps going (`2^71` displays `"2"`), and
        // subtracting back down lands exactly on `2^70` and then `512Ei`.
        let y = x.checked_add(&x).unwrap();
        assert_eq!((y.as_str(), y > x), ("2", true));
        let back = y.checked_sub(&x).unwrap();
        assert_eq!((back.as_str(), &back), ("1", &x));
        let mut w = q("1Ei");
        for _ in 0..9 {
            w = w.checked_add(&w).unwrap();
        }
        assert_eq!(w.as_str(), "512Ei");
        let half = back.checked_sub(&w).unwrap();
        assert_eq!(half.as_str(), "512Ei");
        assert_eq!(half, w);
        // Far beyond the i128 fast path (`2^130` = `1024^13`).
        let mut z = ei;
        for _ in 0..70 {
            z = z.checked_add(&z).unwrap();
        }
        assert_eq!(z.as_str(), "1");
        assert!(z > x && z > q("1e39"));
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
    /// k8s.io/apimachinery v0.37.3 (the spike's fixture corpus re-checks them end to end).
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
            ("3000000000000000000000000000000E", "3"),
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
    fn cached_flag_and_format() {
        assert!(q("100m").cached);
        assert!(!q("1032Mi").cached);
        assert!(!q("0.5").cached);
        assert!(q("0").cached);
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
        assert!(q("1e1000000").checked_add(&q("1n")).is_none());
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
        assert_eq!(v.as_str(), "5");
        let mut out = Vec::new();
        v.write_json(&mut out);
        assert_eq!(out, br#""5""#);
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
