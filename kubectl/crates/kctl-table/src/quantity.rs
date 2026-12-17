//! Kubernetes `resource.Quantity` parsing, canonical formatting, and comparison.

use std::cmp::Ordering;

use kctl_dyndoc::ScratchBuf;

use crate::error::{TableError, TableErrorKind, err_cold};
use crate::fmt_util::{push_u64, push_u128};

/// Minimum supported decimal exponent (`n` = 1e-9).
const MIN_SCALE: i64 = -9;
/// Maximum supported decimal exponent (`E` = 1e18).
const MAX_SCALE: i64 = 18;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum QuantityFormat {
    DecimalSi,
    BinarySi,
}

/// Compact parsed Kubernetes resource quantity (`<= 16 B`).
///
/// The numeric value is `value * 10^scale`. Quantities compare numerically, so
/// `1Ki == 1024` and `1k > 1000m`.
#[derive(Clone, Copy, Debug)]
pub struct Quantity {
    value: i64,
    scale: i8,
    format: QuantityFormat,
}

const _: () = assert!(core::mem::size_of::<Quantity>() <= 16);

impl Quantity {
    /// Returns `true` when the quantity represents zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.value == 0
    }

    fn scaled_to(&self, target_scale: i32) -> i128 {
        let mut value = i128::from(self.value);
        let scale = i32::from(self.scale);
        let mut remaining = scale.saturating_sub(target_scale);
        while remaining > 0 {
            value = value.saturating_mul(10);
            remaining -= 1;
        }
        value
    }
}

impl PartialEq for Quantity {
    fn eq(&self, other: &Self) -> bool {
        Ord::cmp(self, other) == Ordering::Equal
    }
}

impl Eq for Quantity {}

impl PartialOrd for Quantity {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(Ord::cmp(self, other))
    }
}

impl Ord for Quantity {
    fn cmp(&self, other: &Self) -> Ordering {
        let min_scale = i32::from(self.scale).min(i32::from(other.scale));
        self.scaled_to(min_scale).cmp(&other.scaled_to(min_scale))
    }
}

enum Suffix {
    Decimal { base_exp: i64 },
    Binary { shift: u32 },
}

impl Suffix {
    fn format(&self) -> QuantityFormat {
        match self {
            Self::Decimal { .. } => QuantityFormat::DecimalSi,
            Self::Binary { .. } => QuantityFormat::BinarySi,
        }
    }
}

fn parse_suffix(suffix: &str) -> Result<Suffix, TableError> {
    let parsed = match suffix {
        "" => Suffix::Decimal { base_exp: 0 },
        "n" => Suffix::Decimal { base_exp: -9 },
        "u" => Suffix::Decimal { base_exp: -6 },
        "m" => Suffix::Decimal { base_exp: -3 },
        "k" => Suffix::Decimal { base_exp: 3 },
        "M" => Suffix::Decimal { base_exp: 6 },
        "G" => Suffix::Decimal { base_exp: 9 },
        "T" => Suffix::Decimal { base_exp: 12 },
        "P" => Suffix::Decimal { base_exp: 15 },
        "E" => Suffix::Decimal { base_exp: 18 },
        "Ki" => Suffix::Binary { shift: 10 },
        "Mi" => Suffix::Binary { shift: 20 },
        "Gi" => Suffix::Binary { shift: 30 },
        "Ti" => Suffix::Binary { shift: 40 },
        "Pi" => Suffix::Binary { shift: 50 },
        "Ei" => Suffix::Binary { shift: 60 },
        _ => {
            return Err(err_cold(
                TableErrorKind::InvalidQuantity,
                "unknown quantity suffix",
            ));
        }
    };
    Ok(parsed)
}

fn pow10_i128(exp: u32) -> Option<i128> {
    let mut value = 1i128;
    for _ in 0..exp {
        value = value.checked_mul(10)?;
    }
    Some(value)
}

fn invalid(detail: &str) -> TableError {
    err_cold(TableErrorKind::InvalidQuantity, detail)
}

fn overflow(detail: &str) -> TableError {
    err_cold(TableErrorKind::QuantityOverflow, detail)
}

fn parse_decimal_quantity(
    mut mantissa: i64,
    frac_len: i64,
    base_exp: i64,
) -> Result<Quantity, TableError> {
    let mut scale = base_exp - frac_len;
    if scale < MIN_SCALE {
        return Err(invalid("quantity precision is finer than 1n"));
    }
    while mantissa != 0 && mantissa % 10 == 0 {
        mantissa /= 10;
        scale += 1;
    }
    if scale > MAX_SCALE {
        return Err(overflow("quantity magnitude out of range"));
    }
    if scale >= 0 {
        let exp = u32::try_from(scale).map_err(|_err| overflow("quantity exponent overflow"))?;
        let factor = pow10_i128(exp).ok_or_else(|| overflow("quantity magnitude overflow"))?;
        let magnitude = i128::from(mantissa)
            .checked_mul(factor)
            .ok_or_else(|| overflow("quantity magnitude overflow"))?;
        if magnitude > i128::from(i64::MAX) {
            return Err(overflow("quantity magnitude exceeds int64"));
        }
    }
    let scale_i8 = i8::try_from(scale).map_err(|_err| overflow("quantity scale overflow"))?;
    Ok(Quantity {
        value: mantissa,
        scale: scale_i8,
        format: QuantityFormat::DecimalSi,
    })
}

fn parse_binary_quantity(mantissa: i64, frac_len: i64, shift: u32) -> Result<Quantity, TableError> {
    let factor = 1i128 << shift;
    let numerator = i128::from(mantissa)
        .checked_mul(factor)
        .ok_or_else(|| overflow("binary quantity magnitude overflow"))?;
    let bytes = if frac_len > 0 {
        let exp = u32::try_from(frac_len).map_err(|_err| overflow("binary exponent overflow"))?;
        let denominator =
            pow10_i128(exp).ok_or_else(|| overflow("binary quantity denominator overflow"))?;
        if numerator % denominator != 0 {
            return Err(invalid(
                "binary quantity is not an integral number of bytes",
            ));
        }
        numerator / denominator
    } else {
        numerator
    };
    if bytes > i128::from(i64::MAX) {
        return Err(overflow("binary quantity magnitude exceeds int64"));
    }
    let value = i64::try_from(bytes).map_err(|_err| overflow("binary quantity overflow"))?;
    Ok(Quantity {
        value,
        scale: 0,
        format: QuantityFormat::BinarySi,
    })
}

/// Parses a Kubernetes `resource.Quantity` string.
///
/// Supports decimal SI suffixes `n`, `u`, `m`, `k`, `M`, `G`, `T`, `P`, `E`
/// and binary IEC suffixes `Ki`, `Mi`, `Gi`, `Ti`, `Pi`, `Ei`.
///
/// # Errors
/// Returns [`TableErrorKind::InvalidQuantity`] for malformed, negative, overly
/// precise, or unknown-suffix input, and [`TableErrorKind::QuantityOverflow`]
/// when the value cannot fit the compact `int64` representation.
pub fn parse_quantity(input: &str) -> Result<Quantity, TableError> {
    let bytes = input.as_bytes();
    let mut idx = 0usize;
    match bytes.first() {
        Some(b'+') => idx = 1,
        Some(b'-') => return Err(invalid("quantity cannot be negative")),
        Some(_) => {}
        None => return Err(invalid("quantity is empty")),
    }
    let digits_start = idx;
    let mut mantissa = 0i64;
    let mut frac_len = 0i64;
    let mut seen_digit = false;
    let mut seen_dot = false;
    while let Some(&byte) = bytes.get(idx) {
        if byte.is_ascii_digit() {
            seen_digit = true;
            mantissa = mantissa
                .checked_mul(10)
                .and_then(|value| value.checked_add(i64::from(byte - b'0')))
                .ok_or_else(|| overflow("quantity numeric overflow"))?;
            if seen_dot {
                frac_len += 1;
            }
            idx += 1;
        } else if byte == b'.' && !seen_dot {
            seen_dot = true;
            idx += 1;
        } else {
            break;
        }
    }
    if !seen_digit || idx == digits_start {
        return Err(invalid("quantity has no digits"));
    }
    let suffix_text = input.get(idx..).unwrap_or("");
    let suffix = parse_suffix(suffix_text)?;
    if frac_len > 0 {
        while frac_len > 0 && mantissa != 0 && mantissa % 10 == 0 {
            mantissa /= 10;
            frac_len -= 1;
        }
    }
    if mantissa == 0 {
        return Ok(Quantity {
            value: 0,
            scale: 0,
            format: suffix.format(),
        });
    }
    match suffix {
        Suffix::Decimal { base_exp } => parse_decimal_quantity(mantissa, frac_len, base_exp),
        Suffix::Binary { shift } => parse_binary_quantity(mantissa, frac_len, shift),
    }
}

fn decimal_suffix(scale: i32) -> &'static str {
    match scale {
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
    }
}

fn format_binary(value: i64, out: &mut ScratchBuf) {
    const SUFFIXES: [(u32, &str); 6] = [
        (6, "Ei"),
        (5, "Pi"),
        (4, "Ti"),
        (3, "Gi"),
        (2, "Mi"),
        (1, "Ki"),
    ];
    for &(power, suffix) in &SUFFIXES {
        let unit = 1i64 << (10 * power);
        if value % unit == 0 {
            let scaled = u64::try_from(value / unit).unwrap_or(0);
            push_u64(scaled, out);
            out.push_str(suffix);
            return;
        }
    }
    push_u64(u64::try_from(value).unwrap_or(0), out);
}

/// Formats a [`Quantity`] in Kubernetes canonical form, appending to `out`.
///
/// Examples: `1500m`, `1k`, `1Ki`, `1536Mi`, `0`.
pub fn format_quantity(quantity: Quantity, out: &mut ScratchBuf) {
    if quantity.value == 0 {
        out.push_byte(b'0');
        return;
    }
    if quantity.format == QuantityFormat::BinarySi && quantity.scale == 0 {
        format_binary(quantity.value, out);
        return;
    }
    let mut value = quantity.value;
    let mut scale = i32::from(quantity.scale);
    while value != 0 && value % 10 == 0 {
        value /= 10;
        scale += 1;
    }
    let remainder = scale.rem_euclid(3);
    let suffix_scale = scale - remainder;
    let mut mantissa = u128::try_from(value).unwrap_or(0);
    for _ in 0..u32::try_from(remainder).unwrap_or(0) {
        mantissa = mantissa.saturating_mul(10);
    }
    push_u128(mantissa, out);
    out.push_str(decimal_suffix(suffix_scale));
}
