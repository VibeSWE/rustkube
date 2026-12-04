//! `resource.Quantity` parsing and canonical formatting, ported from
//! `k8s.io/apimachinery/pkg/api/resource` (`ParseQuantity`, `CanonicalizeBytes`, `String`).
//!
//! Upstream keeps a parsed amount (`int64Amount` fast path or `inf.Dec` slow path) plus an
//! optional cached string `s`. `ParseQuantity` caches the *input* verbatim when it is already
//! in "canonical form" by its own (quirky) test, so `"+1"`, `"010"` and `"1.G"` round-trip
//! unchanged while `"0.5"` becomes `"500m"` and `"1024Mi"` becomes `"1Gi"`. Both wire encoders
//! emit `String()`, so a parsed quantity is fully described by its output string plus whether
//! that string was the cached input (which matters for JSON `null`, see
//! [`crate::Quantity::unmarshal_json_null`]).
//!
//! The slow path uses a symbolic big decimal (`digits × 10^-scale`) instead of materialising
//! powers of ten, so `"1e400"` and other extreme exponents cost O(input) instead of upstream's
//! `big.Int` exponentiation.

use std::cmp::Ordering;
use std::fmt;

/// `ParseQuantity` failure (upstream error variables).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    DecimalExponent,
    BinarySI,
    DecimalSI,
}

/// Result of [`parse`]: the `String()` output and whether it is the cached input.
pub(crate) struct Parsed {
    pub(crate) repr: String,
    pub(crate) cached: bool,
}

struct Parts<'a> {
    positive: bool,
    value: &'a [u8],
    num: &'a [u8],
    denom: &'a [u8],
    suffix: &'a [u8],
}

/// `parseQuantityString`.
fn split(s: &[u8]) -> Result<Parts<'_>, QuantityError> {
    let end = s.len();
    let mut positive = true;
    let mut pos = 0;
    if pos < end {
        match s[0] {
            b'-' => {
                positive = false;
                pos += 1;
            }
            b'+' => pos += 1,
            _ => {}
        }
    }
    let zero = Parts {
        positive,
        value: b"0",
        num: b"0",
        denom: b"",
        suffix: b"",
    };
    // Strip leading zeros.
    loop {
        if pos >= end {
            return Ok(zero);
        }
        if s[pos] != b'0' {
            break;
        }
        pos += 1;
    }
    // Numerator.
    let mut i = pos;
    while i < end && s[i].is_ascii_digit() {
        i += 1;
    }
    if i >= end {
        return Ok(Parts {
            positive,
            value: s,
            num: &s[pos..],
            denom: b"",
            suffix: b"",
        });
    }
    let num: &[u8] = if i == pos { b"0" } else { &s[pos..i] };
    pos = i;
    // Denominator.
    let mut denom: &[u8] = b"";
    if s[pos] == b'.' {
        pos += 1;
        let mut i = pos;
        while i < end && s[i].is_ascii_digit() {
            i += 1;
        }
        if i >= end {
            return Ok(Parts {
                positive,
                value: s,
                num,
                denom: &s[pos..],
                suffix: b"",
            });
        }
        denom = &s[pos..i];
        pos = i;
    }
    let value = &s[..pos];
    // Suffix: letters, an optional sign, then digits.
    let suffix_start = pos;
    let mut i = pos;
    while i < end && b"eEinumkKMGTP".contains(&s[i]) {
        i += 1;
    }
    if i < end && (s[i] == b'-' || s[i] == b'+') {
        i += 1;
    }
    while i < end && s[i].is_ascii_digit() {
        i += 1;
    }
    if i < end {
        return Err(QuantityError::FormatWrong);
    }
    Ok(Parts {
        positive,
        value,
        num,
        denom,
        suffix: &s[suffix_start..],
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
        if v > i64::MAX as u64 + 1 {
            return None;
        }
        Some((v as i64).wrapping_neg())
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
        [b'e' | b'E', rest @ ..] if !rest.is_empty() => {
            // Upstream truncates the parsed int64 to int32.
            (10, go_parse_i64(rest)? as i32, DecimalExponent)
        }
        _ => return None,
    })
}

/// `quantitySuffixer.constructBytes` for base 10.
fn push_decimal_suffix(out: &mut String, exponent: i32, format: Format) {
    match format {
        Format::DecimalExponent => {
            if exponent != 0 {
                out.push('e');
                out.push_str(&exponent.to_string());
            }
        }
        _ => out.push_str(match exponent {
            -9 => "n",
            -6 => "u",
            -3 => "m",
            3 => "k",
            6 => "M",
            9 => "G",
            12 => "T",
            15 => "P",
            18 => "E",
            // `0` is "", and an exponent with no DecimalSI suffix silently gets none.
            _ => "",
        }),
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

/// Base-1024 canonical form of a non-zero integer (`AsCanonicalBase1024Bytes`).
fn base1024(v: i128) -> String {
    let mut a = v.unsigned_abs();
    let mut e = 0;
    while a >= 1024 && a % 1024 == 0 {
        a /= 1024;
        e += 1;
    }
    let mut s = String::new();
    if v < 0 {
        s.push('-');
    }
    s.push_str(&a.to_string());
    s.push_str(binary_suffix(e));
    s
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
            return base1024(v);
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
    push_decimal_suffix(&mut s, exponent, format);
    s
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
            let mut head = Vec::new();
            while carry > 0 {
                head.push((carry % 10) as u8);
                carry /= 10;
            }
            head.reverse();
            head.extend_from_slice(&self.digits);
            self.digits = head;
        }
    }

    /// `Round(x, 9, inf.RoundUp)` on a non-negative non-zero value.
    fn round_up_nano(&mut self) {
        if self.scale <= 9 {
            return;
        }
        let drop = self.scale - 9;
        self.scale = 9;
        let keep = self.digits.len() as i64 - drop;
        if keep <= 0 {
            // Every digit is below 1n: RoundUp makes it exactly 1n.
            self.digits = vec![1];
            return;
        }
        let inexact = self.digits[keep as usize..].iter().any(|&d| d != 0);
        self.digits.truncate(keep as usize);
        if inexact {
            let mut i = self.digits.len();
            loop {
                if i == 0 {
                    self.digits.insert(0, 1);
                    break;
                }
                i -= 1;
                if self.digits[i] == 9 {
                    self.digits[i] = 0;
                } else {
                    self.digits[i] += 1;
                    break;
                }
            }
        }
    }

    /// Integer part (when it fits `u128`) and whether a non-zero fraction exists.
    fn split_int(&self) -> Option<(u128, bool)> {
        let len = self.digits.len() as i64;
        let int_len = len - self.scale;
        if int_len > 30 {
            return None;
        }
        let mut int = 0u128;
        let mut frac = false;
        for (i, &d) in self.digits.iter().enumerate() {
            if (i as i64) < int_len {
                int = int * 10 + u128::from(d);
            } else if d != 0 {
                frac = true;
            }
        }
        if self.scale < 0 {
            for _ in 0..-self.scale {
                int *= 10;
            }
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

/// `CanonicalizeBytes` for the `inf.Dec` slow path (`d` non-zero, rounded to nano).
fn canonical_dec(mut d: BigDec, negative: bool, format: Format) -> Result<String, QuantityError> {
    let mut format = format;
    if format == Format::BinarySI {
        if d.cmp_u64(1024) == Ordering::Less {
            format = Format::DecimalSI;
        } else {
            match d.split_int() {
                // Capped at MaxInt64, so the integer always fits.
                Some((int, false)) => {
                    let v = int as i128;
                    return Ok(base1024(if negative { -v } else { v }));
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
    s.extend(d.digits.iter().map(|&c| (b'0' + c) as char));
    push_decimal_suffix(&mut s, exponent, format);
    Ok(s)
}

/// `ParseQuantity(s)` followed by `String()`.
pub(crate) fn parse(s: &[u8]) -> Result<Parsed, QuantityError> {
    if s.is_empty() {
        return Err(QuantityError::FormatWrong);
    }
    if s == b"0" {
        return Ok(Parsed {
            repr: "0".to_owned(),
            cached: true,
        });
    }
    let p = split(s)?;
    let (base, exponent, format) = interpret(p.suffix).ok_or(QuantityError::Suffix)?;

    let (precision, mut scale, mantissa): (i64, i32, i64) = match format {
        Format::DecimalExponent | Format::DecimalSI => {
            (18 - (p.num.len() + p.denom.len()) as i64, exponent, 1)
        }
        // Only non-negative binary exponents without a fraction take the fast path; the
        // precision is `15 - len(num) - int32(float32(exponent)*3/10) - 1` (exponents 10..60).
        Format::BinarySI if exponent >= 0 && p.denom.is_empty() => (
            15 - p.num.len() as i64 - (i64::from(exponent) * 3 / 10) - 1,
            0,
            1i64 << exponent,
        ),
        Format::BinarySI => (-1, 0, 1),
    };

    if precision >= 0 {
        scale = scale.wrapping_sub(p.denom.len() as i32);
        if scale >= -9 {
            let mut shifted = Vec::with_capacity(p.num.len() + p.denom.len());
            shifted.extend_from_slice(p.num);
            shifted.extend_from_slice(p.denom);
            let value = go_parse_i64(&shifted).ok_or(QuantityError::Numeric)?;
            if let Some(result) = value.checked_mul(mantissa) {
                let result = if p.positive { result } else { -result };
                let cached = match format {
                    Format::BinarySI => exponent % 10 == 0 && value & 0x07 != 0,
                    _ => scale % 3 == 0 && !shifted.ends_with(b"000") && shifted[0] != b'0',
                };
                let repr = if cached {
                    // Only ASCII bytes survive `split`.
                    String::from_utf8_lossy(s).into_owned()
                } else {
                    canonical_i64(result, scale, format)
                };
                return Ok(Parsed { repr, cached });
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
            cached: false,
        });
    }
    if base == 10 {
        d.scale -= i64::from(exponent);
        if !(-MAX_SLOW_SCALE..=MAX_SLOW_SCALE).contains(&d.scale) {
            return Err(QuantityError::Numeric);
        }
    } else {
        d.shl(exponent as u32);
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
    Ok(Parsed {
        repr: canonical_dec(d, !p.positive, format)?,
        cached: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(s: &str) -> Result<String, QuantityError> {
        parse(s.as_bytes()).map(|p| p.repr)
    }

    /// Every pair below was produced by `resource.MustParse(in)` + `json.Marshal` with
    /// k8s.io/apimachinery v0.37.3 (the fixture corpus re-checks them end to end).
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

    /// Regression (Astra 6.2 re-verification P1, `testdata/cases/bad-quantity-no-digits-*`
    /// and `quantity-no-digits`): a numeric part without any digit used to be read as zero
    /// on the `inf.Dec` slow path. Upstream's `SetString` fails there, but the int64 fast
    /// path happily parses the implied `"0"`, so which inputs fail depends on the suffix.
    /// Every expectation below was checked against `resource.ParseQuantity` v0.37.3.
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
    fn cached_flag_matches_upstream_reuse_rule() {
        assert!(parse(b"100m").unwrap().cached);
        assert!(parse(b"1032Mi").map(|p| !p.cached).unwrap());
        assert!(parse(b"0.5").map(|p| !p.cached).unwrap());
        assert!(parse(b"0").unwrap().cached);
    }
}
