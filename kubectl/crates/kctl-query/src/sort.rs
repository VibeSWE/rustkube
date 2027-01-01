//! `--sort-by` list ordering over compiled jsonpath keys.

use core::cmp::Ordering;
use std::borrow::Cow;

use kctl_dyndoc::{DynDoc, DynNode, NodeId};

use crate::error::{QueryError, QueryErrorKind, err_cold};
use crate::eval::QueryScratch;
use crate::parser::parse_path_expression_maybe_braced;

/// Evaluates `expr` once per list item and returns item indices in sorted order.
///
/// `list_node` may identify the array node directly (for example a List's `items` node) or
/// an object containing an `items` array. Missing/null values sort first. Values compare
/// numerically when both are numbers (exact `i64`/`f64` total order) and by boolean order for
/// booleans. Two strings compare as Kubernetes `resource.Quantity` values when both parse as
/// quantities (`64Mi < 1G`, `250m < 0.5`), and byte-wise otherwise, as upstream
/// `kubectl --sort-by` (`sorter.go` `isLess`) does. Upstream mixes the two rules for a
/// quantity/non-quantity pair, which is not transitive (`"2" < "10" < "15a" < "2"`); here every
/// quantity sorts before every non-quantity string so the comparator stays a total order.
/// That only differs from upstream where upstream's own order is cyclic, because a
/// non-quantity string that sorts byte-wise before a quantity must start with a byte `<= b'9'`.
/// Ties retain their original relative order.
///
/// # Errors
/// Returns a cold [`QueryError`] when `expr` is malformed, `list_node` is not a list, or
/// evaluation fails.
pub fn sort_list_indices(
    doc: &DynDoc,
    list_node: NodeId,
    expr: &str,
) -> Result<Vec<usize>, QueryError> {
    let normalized = normalize_sort_expr(expr);
    let path = parse_path_expression_maybe_braced(&normalized)?;
    let items = list_items(doc, list_node)?;
    let mut scratch = QueryScratch::new();
    let mut keys: Vec<Option<NodeId>> = Vec::with_capacity(items.len());
    for &item in items {
        path.eval_from(doc, item, &mut scratch, 0)?;
        let key = scratch.slot_mut(0)?.current.first().copied();
        keys.push(key);
    }
    let mut indices: Vec<usize> = (0..items.len()).collect();
    indices.sort_by(|&left, &right| {
        compare_keys(doc, &keys, left, right).then_with(|| left.cmp(&right))
    });
    Ok(indices)
}

fn needs_dot_prefix(expr: &str) -> bool {
    !expr.is_empty()
        && !expr
            .as_bytes()
            .first()
            .is_some_and(|byte| matches!(byte, b'.' | b'$' | b'@' | b'['))
}

fn normalize_sort_expr(src: &str) -> Cow<'_, str> {
    let trimmed = src.trim();
    if let Some(inner) = trimmed
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
    {
        let inner = inner.trim();
        if needs_dot_prefix(inner) {
            return Cow::Owned(format!(".{inner}"));
        }
        return Cow::Borrowed(trimmed);
    }
    if needs_dot_prefix(trimmed) {
        return Cow::Owned(format!(".{trimmed}"));
    }
    Cow::Borrowed(trimmed)
}

fn list_items(doc: &DynDoc, list_node: NodeId) -> Result<&[NodeId], QueryError> {
    if let Some(items) = doc.array(list_node) {
        return Ok(items);
    }
    if let Some(items_id) = doc.get_field(list_node, "items") {
        if let Some(items) = doc.array(items_id) {
            return Ok(items);
        }
    }
    Err(err_cold(
        QueryErrorKind::InvalidNode,
        usize::try_from(list_node.index()).unwrap_or(0),
        "list node is not an array or an object with an `items` array",
    ))
}

fn compare_keys(doc: &DynDoc, keys: &[Option<NodeId>], left: usize, right: usize) -> Ordering {
    let left_key = keys.get(left).copied().flatten();
    let right_key = keys.get(right).copied().flatten();
    match (left_key, right_key) {
        (None, None) => Ordering::Equal,
        (None, Some(right_id)) => sort_rank(None).cmp(&sort_rank(doc.node(right_id))),
        (Some(left_id), None) => sort_rank(doc.node(left_id)).cmp(&sort_rank(None)),
        (Some(a), Some(b)) => compare_nodes(doc, a, b),
    }
}

fn sort_rank(node: Option<&DynNode>) -> u8 {
    match node {
        Some(DynNode::Null) | None => 0,
        Some(DynNode::Int(_) | DynNode::Float(_)) => 1,
        Some(DynNode::Str(_)) => 2,
        Some(DynNode::Bool(_)) => 3,
        Some(DynNode::Array { .. } | DynNode::Object { .. }) => 4,
    }
}

fn compare_nodes(doc: &DynDoc, left: NodeId, right: NodeId) -> Ordering {
    let left_node = doc.node(left);
    let right_node = doc.node(right);
    let left_rank = sort_rank(left_node);
    let right_rank = sort_rank(right_node);
    if left_rank != right_rank {
        return left_rank.cmp(&right_rank);
    }
    match (left_node, right_node) {
        (Some(DynNode::Int(x)), Some(DynNode::Int(y))) => x.cmp(y),
        (Some(DynNode::Int(x)), Some(DynNode::Float(y))) => cmp_int_float(*x, *y),
        (Some(DynNode::Float(x)), Some(DynNode::Int(y))) => cmp_int_float(*y, *x).reverse(),
        (Some(DynNode::Float(x)), Some(DynNode::Float(y))) => x.total_cmp(y),
        (Some(DynNode::Str(x)), Some(DynNode::Str(y))) => {
            compare_strings(doc.str_span(*x), doc.str_span(*y))
        }
        (Some(DynNode::Bool(x)), Some(DynNode::Bool(y))) => x.cmp(y),
        _ => Ordering::Equal,
    }
}

/// Upstream `isLess` string rule, made total: empty string first, then quantities
/// (by exact nano-unit value), then remaining non-quantity strings byte-wise.
fn compare_strings(left: &str, right: &str) -> Ordering {
    match (left.is_empty(), right.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => match (sort_quantity_nanos(left), sort_quantity_nanos(right)) {
            (Some(left_value), Some(right_value)) => left_value.cmp(&right_value),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => left.cmp(right),
        },
    }
}

/// Sort key matching upstream `resource.ParseQuantity` + `Quantity.Cmp`: no surrounding
/// whitespace is accepted, and precision finer than nano rounds away from zero.
fn sort_quantity_nanos(input: &str) -> Option<i128> {
    if input.trim().len() != input.len() {
        return None;
    }
    parse_quantity_scaled(input, 9, true)
}

/// Exact strict total order between an `i64` and an `f64`, avoiding `i64 as f64`
/// rounding near `2^53` that would otherwise violate transitivity.
fn cmp_int_float(int_val: i64, float_val: f64) -> Ordering {
    // Exact IEEE-754 bounds for i64: [-2^63, +2^63).
    const I64_MIN_F64: f64 = f64::from_bits(0xC3E0_0000_0000_0000);
    const I64_UPPER_F64: f64 = f64::from_bits(0x43E0_0000_0000_0000);
    if float_val.is_nan() {
        return if float_val.is_sign_negative() {
            Ordering::Greater
        } else {
            Ordering::Less
        };
    }
    if float_val < I64_MIN_F64 {
        return Ordering::Greater;
    }
    if float_val >= I64_UPPER_F64 {
        return Ordering::Less;
    }
    #[allow(clippy::cast_possible_truncation)]
    let trunc = float_val.trunc() as i64;
    match int_val.cmp(&trunc) {
        Ordering::Equal => {
            let frac = float_val.fract();
            if frac > 0.0 {
                Ordering::Less
            } else if frac < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }
        other => other,
    }
}

/// Parses a Kubernetes `resource.Quantity` string into exact milli-units when representable.
///
/// Returns `None` for any string that does not match the full quantity grammar or whose
/// value overflows `i128` milli-units. Surrounding whitespace is ignored; the remainder must
/// be an optional sign, integer/decimal digits, and an optional binary or decimal SI suffix
/// (or a decimal exponent).
pub fn parse_quantity_millis(input: &str) -> Option<i128> {
    parse_quantity_scaled(input.trim(), 3, false)
}

/// Parses a quantity into `10^-unit_power` units. Precision finer than the unit truncates
/// toward zero, or rounds away from zero when `round_away` is set (upstream `inf.RoundUp`).
fn parse_quantity_scaled(trimmed: &str, unit_power: i32, round_away: bool) -> Option<i128> {
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut index = 0usize;
    let mut negative = false;
    match bytes.first().copied()? {
        b'+' => index = 1,
        b'-' => {
            negative = true;
            index = 1;
        }
        _ => {}
    }
    let mut mantissa: i128 = 0;
    let mut integer_digits = 0usize;
    while let Some(&byte) = bytes.get(index) {
        let Some(digit) = decode_quantity_digit(byte) else {
            break;
        };
        mantissa = mantissa.checked_mul(10)?.checked_add(i128::from(digit))?;
        integer_digits += 1;
        index += 1;
    }
    let mut fractional_digits: i32 = 0;
    let mut fractional_count = 0usize;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        while let Some(&byte) = bytes.get(index) {
            let Some(digit) = decode_quantity_digit(byte) else {
                break;
            };
            mantissa = mantissa.checked_mul(10)?.checked_add(i128::from(digit))?;
            fractional_digits = fractional_digits.checked_add(1)?;
            fractional_count += 1;
            index += 1;
        }
    }
    if integer_digits == 0 && fractional_count == 0 {
        return None;
    }
    let suffix = trimmed.get(index..)?;
    let (binary_shift, decimal_exponent) = parse_quantity_suffix(suffix)?;
    let mut magnitude = if binary_shift == 0 {
        mantissa
    } else {
        mantissa.checked_mul(1i128.checked_shl(binary_shift)?)?
    };
    let power = unit_power
        .checked_add(decimal_exponent)?
        .checked_sub(fractional_digits)?;
    if power >= 0 {
        let scale = pow10_quantity(u32::try_from(power).ok()?)?;
        magnitude = magnitude.checked_mul(scale)?;
    } else {
        let divisor_power = power.checked_neg().and_then(|v| u32::try_from(v).ok())?;
        if divisor_power <= 38 {
            let divisor = pow10_quantity(divisor_power)?;
            let inexact = magnitude % divisor != 0;
            magnitude /= divisor;
            if round_away && inexact {
                magnitude = magnitude.checked_add(1)?;
            }
        } else {
            magnitude = i128::from(round_away && magnitude != 0);
        }
    }
    if negative {
        magnitude = magnitude.checked_neg()?;
    }
    Some(magnitude)
}

fn decode_quantity_digit(byte: u8) -> Option<u8> {
    if byte.is_ascii_digit() {
        Some(byte - b'0')
    } else {
        None
    }
}

fn parse_quantity_suffix(suffix: &str) -> Option<(u32, i32)> {
    match suffix {
        "" => Some((0, 0)),
        "n" => Some((0, -9)),
        "u" => Some((0, -6)),
        "m" => Some((0, -3)),
        "k" => Some((0, 3)),
        "M" => Some((0, 6)),
        "G" => Some((0, 9)),
        "T" => Some((0, 12)),
        "P" => Some((0, 15)),
        "E" => Some((0, 18)),
        "Ki" => Some((10, 0)),
        "Mi" => Some((20, 0)),
        "Gi" => Some((30, 0)),
        "Ti" => Some((40, 0)),
        "Pi" => Some((50, 0)),
        "Ei" => Some((60, 0)),
        _ => parse_quantity_exponent_suffix(suffix),
    }
}

fn parse_quantity_exponent_suffix(suffix: &str) -> Option<(u32, i32)> {
    let bytes = suffix.as_bytes();
    match bytes.first().copied()? {
        b'e' | b'E' => {}
        _ => return None,
    }
    let rest = suffix.get(1..)?;
    let rest_bytes = rest.as_bytes();
    let mut index = 0usize;
    let negative = match rest_bytes.first().copied()? {
        b'+' => {
            index = 1;
            false
        }
        b'-' => {
            index = 1;
            true
        }
        _ => false,
    };
    let start = index;
    let mut exponent: i32 = 0;
    while let Some(&byte) = rest_bytes.get(index) {
        let digit = decode_quantity_digit(byte)?;
        exponent = exponent.checked_mul(10)?.checked_add(i32::from(digit))?;
        index += 1;
    }
    if index == start {
        return None;
    }
    if negative {
        exponent = exponent.checked_neg()?;
    }
    Some((0, exponent))
}

fn pow10_quantity(exponent: u32) -> Option<i128> {
    if exponent > 38 {
        return None;
    }
    let mut value: i128 = 1;
    let mut remaining = exponent;
    while remaining > 0 {
        value = value.checked_mul(10)?;
        remaining -= 1;
    }
    Some(value)
}
